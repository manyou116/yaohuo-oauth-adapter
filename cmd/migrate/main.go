package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

type report struct {
	Mode                    string `json:"mode"`
	ProviderID              int    `json:"provider_id"`
	ProviderEnabled         bool   `json:"provider_enabled"`
	SourceBindings          int64  `json:"source_bindings"`
	SourceDistinctIDs       int64  `json:"source_distinct_ids"`
	SourceActiveUsers       int64  `json:"source_active_users"`
	SourceDeletedUsers      int64  `json:"source_deleted_users"`
	ProviderBindings        int64  `json:"provider_bindings"`
	MissingBindings         int64  `json:"missing_bindings"`
	ConflictingUserBindings int64  `json:"conflicting_user_bindings"`
	ConflictingOAuthIDs     int64  `json:"conflicting_oauth_ids"`
	InsertedBindings        int64  `json:"inserted_bindings,omitempty"`
	Verified                bool   `json:"verified"`
}

type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func main() {
	mode := flag.String("mode", "dry-run", "dry-run, apply, or verify")
	databaseURL := flag.String("database-url", os.Getenv("DATABASE_URL"), "PostgreSQL connection URL (or DATABASE_URL)")
	slug := flag.String("provider-slug", "yaohuo", "custom OAuth provider slug")
	flag.Parse()

	if *mode != "dry-run" && *mode != "apply" && *mode != "verify" {
		fatal(errors.New("mode must be dry-run, apply, or verify"))
	}
	if strings.TrimSpace(*databaseURL) == "" {
		fatal(errors.New("database URL is required"))
	}
	if strings.TrimSpace(*slug) == "" {
		fatal(errors.New("provider slug is required"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", *databaseURL)
	if err != nil {
		fatal(err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		fatal(fmt.Errorf("connect to PostgreSQL: %w", err))
	}

	if *mode == "apply" {
		result, err := apply(ctx, db, strings.TrimSpace(*slug))
		if err != nil {
			fatal(err)
		}
		result.Mode = *mode
		printReport(result)
		return
	}

	result, err := inspect(ctx, db, strings.TrimSpace(*slug))
	if err != nil {
		fatal(err)
	}
	result.Mode = *mode
	result.Verified = result.SourceBindings > 0 && result.SourceBindings == result.SourceDistinctIDs && result.MissingBindings == 0 && result.ConflictingUserBindings == 0 && result.ConflictingOAuthIDs == 0
	if *mode == "verify" && !result.Verified {
		printReport(result)
		os.Exit(2)
	}
	printReport(result)
}

func apply(ctx context.Context, db *sql.DB, slug string) (report, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return report{}, err
	}
	defer tx.Rollback()

	before, err := inspect(ctx, tx, slug)
	if err != nil {
		return report{}, err
	}
	if before.ProviderEnabled {
		return report{}, errors.New("custom OAuth provider must be disabled while bindings are migrated")
	}
	if before.SourceBindings == 0 {
		return report{}, errors.New("no non-empty users.yaohuo_id values were found")
	}
	if before.SourceBindings != before.SourceDistinctIDs {
		return report{}, errors.New("duplicate users.yaohuo_id values detected")
	}
	if before.ConflictingUserBindings != 0 || before.ConflictingOAuthIDs != 0 {
		return report{}, errors.New("existing custom OAuth bindings conflict with legacy yaohuo IDs")
	}

	result, err := tx.ExecContext(ctx, `
		INSERT INTO user_oauth_bindings (user_id, provider_id, provider_user_id, created_at)
		SELECT id, $1, TRIM(yaohuo_id), NOW()
		FROM users
		WHERE COALESCE(TRIM(yaohuo_id), '') <> ''
		ON CONFLICT (user_id, provider_id) DO NOTHING`, before.ProviderID)
	if err != nil {
		return report{}, fmt.Errorf("insert OAuth bindings: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return report{}, err
	}
	after, err := inspect(ctx, tx, slug)
	if err != nil {
		return report{}, err
	}
	after.InsertedBindings = inserted
	after.Verified = after.SourceBindings == after.SourceDistinctIDs && after.MissingBindings == 0 && after.ConflictingUserBindings == 0 && after.ConflictingOAuthIDs == 0
	if !after.Verified {
		return report{}, errors.New("post-migration verification failed; transaction rolled back")
	}
	if err := tx.Commit(); err != nil {
		return report{}, err
	}
	return after, nil
}

func inspect(ctx context.Context, db queryer, slug string) (report, error) {
	var result report
	if err := db.QueryRowContext(ctx, `SELECT id, enabled FROM custom_oauth_providers WHERE slug = $1`, slug).Scan(&result.ProviderID, &result.ProviderEnabled); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return report{}, fmt.Errorf("custom OAuth provider %q does not exist", slug)
		}
		return report{}, fmt.Errorf("load custom OAuth provider: %w", err)
	}
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*), COUNT(DISTINCT TRIM(yaohuo_id)),
		       COUNT(*) FILTER (WHERE deleted_at IS NULL),
		       COUNT(*) FILTER (WHERE deleted_at IS NOT NULL)
		FROM users
		WHERE COALESCE(TRIM(yaohuo_id), '') <> ''`).Scan(
		&result.SourceBindings,
		&result.SourceDistinctIDs,
		&result.SourceActiveUsers,
		&result.SourceDeletedUsers,
	); err != nil {
		return report{}, fmt.Errorf("inspect legacy yaohuo bindings: %w", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_oauth_bindings WHERE provider_id = $1`, result.ProviderID).Scan(&result.ProviderBindings); err != nil {
		return report{}, err
	}
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM users u
		LEFT JOIN user_oauth_bindings b
		  ON b.user_id = u.id
		 AND b.provider_id = $1
		 AND b.provider_user_id = TRIM(u.yaohuo_id)
		WHERE COALESCE(TRIM(u.yaohuo_id), '') <> '' AND b.id IS NULL`, result.ProviderID).Scan(&result.MissingBindings); err != nil {
		return report{}, err
	}
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM user_oauth_bindings b
		JOIN users u ON u.id = b.user_id
		WHERE b.provider_id = $1
		  AND COALESCE(TRIM(u.yaohuo_id), '') <> ''
		  AND b.provider_user_id <> TRIM(u.yaohuo_id)`, result.ProviderID).Scan(&result.ConflictingUserBindings); err != nil {
		return report{}, err
	}
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM user_oauth_bindings b
		JOIN users u ON TRIM(u.yaohuo_id) = b.provider_user_id
		WHERE b.provider_id = $1
		  AND COALESCE(TRIM(u.yaohuo_id), '') <> ''
		  AND b.user_id <> u.id`, result.ProviderID).Scan(&result.ConflictingOAuthIDs); err != nil {
		return report{}, err
	}
	return result, nil
}

func printReport(result report) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	_, _ = fmt.Fprintf(os.Stderr, "error: %s\n", err)
	os.Exit(1)
}
