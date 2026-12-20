package compiler

import (
	"errors"
	"strings"

	"corvus/control/internal/validate"
)

var errTopLevel = errors.New("found")

// topLevelDirective reports whether an advanced configuration sets directive name at its
// own level (not inside a nested block such as a location): only those conflict with the
// directive Corvus would add at the same level. The snippet is read by the tokenizer that
// validates it, so quotes and comments mean here what they mean to nginx.
func topLevelDirective(cfg, name string) bool {
	return validate.AdvancedStatements(cfg, func(t []string, depth int, _ bool) error {
		if depth == 0 && t[0] == name {
			return errTopLevel
		}
		return nil
	}) == errTopLevel
}

// hasOwnLocation reports whether an advanced configuration defines a location block (read
// by the same tokenizer, so one in a comment or a string does not count).
func hasOwnLocation(cfg string) bool {
	return validate.AdvancedStatements(cfg, func(t []string, depth int, block bool) error {
		if depth == 0 && block && t[0] == "location" {
			return errTopLevel
		}
		return nil
	}) == errTopLevel
}

// topLevelArgs returns the arguments of the first top-level directive name in an
// advanced configuration (nil when it does not set it there).
func topLevelArgs(cfg, name string) []string {
	var args []string
	_ = validate.AdvancedStatements(cfg, func(t []string, depth int, _ bool) error {
		if depth == 0 && t[0] == name {
			args = append([]string{}, t[1:]...)
			return errTopLevel
		}
		return nil
	})
	return args
}

// gzipOffAnywhere reports whether an advanced configuration has "gzip off;" at any depth
// (server level, or inside a location or another nested block).
func gzipOffAnywhere(cfg string) bool {
	return validate.AdvancedStatements(cfg, func(t []string, _ int, block bool) error {
		if !block && len(t) == 2 && t[0] == "gzip" && strings.EqualFold(t[1], "off") {
			return errTopLevel
		}
		return nil
	}) == errTopLevel
}
