package rustsql

import (
	"errors"
	"strings"
)

func isNoActiveTxError(err error) bool {
	var rsErr *Error
	if errors.As(err, &rsErr) {
		return strings.Contains(strings.ToLower(rsErr.Message), "no transaction is active")
	}
	return false
}

func (c *Conn) markTxIfFailedMultiStmt(query string) {
	stmts := splitSQLStatements(query)
	if len(stmts) <= 1 {
		return
	}
	for _, stmt := range stmts {
		toks := leadingSQLTokens(stmt, 1)
		if len(toks) == 0 {
			continue
		}
		switch toks[0] {
		case "BEGIN":
			c.inTx = true
			c.explicitTx = true
		case "SAVEPOINT":
			c.inTx = true
		}
	}
}

func (c *Conn) releaseSavepointName(name string) {
	lower := strings.ToLower(name)
	found := -1
	for i := len(c.savepoints) - 1; i >= 0; i-- {
		if c.savepoints[i] == lower {
			found = i
			break
		}
	}
	if found >= 0 {
		c.savepoints = c.savepoints[:found]
	} else if len(c.savepoints) > 0 {
		c.savepoints = c.savepoints[:len(c.savepoints)-1]
	}
	if !c.explicitTx && len(c.savepoints) == 0 {
		c.inTx = false
	}
}

func (c *Conn) rollbackToSavepointName(name string) {
	lower := strings.ToLower(name)
	for i := len(c.savepoints) - 1; i >= 0; i-- {
		if c.savepoints[i] == lower {
			c.savepoints = c.savepoints[:i+1]
			return
		}
	}
}

func lexStmtHeadTokens(sqlStr string, maxTokens int) []string {
	n := len(sqlStr)
	out := make([]string, 0, maxTokens)
	for i := 0; i < n && len(out) < maxTokens; {
		b := sqlStr[i]
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' {
			i++
		} else if b == '-' && i+1 < n && sqlStr[i+1] == '-' {
			i += 2
			for i < n && sqlStr[i] != '\n' {
				i++
			}
		} else if b == '/' && i+1 < n && sqlStr[i+1] == '*' {
			i += 2
			for i+1 < n && !(sqlStr[i] == '*' && sqlStr[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
		} else if b == '"' || b == '`' || b == '\'' {
			q := b
			i++
			var sb strings.Builder
			for i < n {
				if sqlStr[i] == q {
					if i+1 < n && sqlStr[i+1] == q {
						sb.WriteByte(q)
						i += 2
						continue
					}
					i++
					break
				}
				sb.WriteByte(sqlStr[i])
				i++
			}
			out = append(out, sb.String())
		} else if b == '[' {
			i++
			s := i
			for i < n && sqlStr[i] != ']' {
				i++
			}
			out = append(out, sqlStr[s:i])
			if i < n {
				i++
			}
		} else if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' {
			s := i
			i++
			for i < n && ((sqlStr[i] >= 'a' && sqlStr[i] <= 'z') || (sqlStr[i] >= 'A' && sqlStr[i] <= 'Z') || (sqlStr[i] >= '0' && sqlStr[i] <= '9') || sqlStr[i] == '_') {
				i++
			}
			out = append(out, sqlStr[s:i])
		} else {
			break
		}
	}
	return out
}

func (c *Conn) updateTxState(query string) {
	for _, stmt := range splitSQLStatements(query) {
		toks := lexStmtHeadTokens(stmt, 5)
		if len(toks) == 0 {
			continue
		}
		switch strings.ToUpper(toks[0]) {
		case "BEGIN":
			c.inTx = true
			c.explicitTx = true
		case "COMMIT", "END":
			c.inTx = false
			c.explicitTx = false
			c.savepoints = nil
			c.readOnlyTx = false
		case "SAVEPOINT":
			c.inTx = true
			name := ""
			if len(toks) >= 2 {
				name = strings.ToLower(toks[1])
			}
			c.savepoints = append(c.savepoints, name)
		case "RELEASE":
			name := ""
			if len(toks) >= 3 && strings.EqualFold(toks[1], "SAVEPOINT") {
				name = toks[2]
			} else if len(toks) >= 2 {
				name = toks[1]
			}
			c.releaseSavepointName(name)
		case "ROLLBACK":
			idx := 1
			if idx < len(toks) && strings.EqualFold(toks[idx], "TRANSACTION") {
				idx++
			}
			if idx < len(toks) && strings.EqualFold(toks[idx], "TO") {
				idx++
				if idx < len(toks) && strings.EqualFold(toks[idx], "SAVEPOINT") {
					idx++
				}
				if idx < len(toks) {
					c.rollbackToSavepointName(toks[idx])
				}
			} else {
				c.inTx = false
				c.explicitTx = false
				c.savepoints = nil
				c.readOnlyTx = false
			}
		}
	}
}

var introspectionPragmas = map[string]bool{
	"table_info":        true,
	"table_xinfo":       true,
	"table_list":        true,
	"index_list":        true,
	"index_info":        true,
	"index_xinfo":       true,
	"foreign_key_list":  true,
	"foreign_key_check": true,
	"database_list":     true,
	"collation_list":    true,
	"function_list":     true,
	"module_list":       true,
	"pragma_list":       true,
	"compile_options":   true,
	"integrity_check":   true,
	"quick_check":       true,
}

var readSettingPragmas = map[string]bool{
	"journal_mode":       true,
	"synchronous":        true,
	"foreign_keys":       true,
	"cache_size":         true,
	"page_size":          true,
	"page_count":         true,
	"freelist_count":     true,
	"schema_version":     true,
	"user_version":       true,
	"application_id":     true,
	"encoding":           true,
	"busy_timeout":       true,
	"query_only":         true,
	"temp_store":         true,
	"mmap_size":          true,
	"wal_autocheckpoint": true,
	"max_page_count":     true,
	"auto_vacuum":        true,
	"data_version":       true,
	"read_uncommitted":   true,
}

func isReadOnlyPragmaStmt(stmt string) bool {
	s := strings.TrimSpace(stripLeadingComments(stmt))
	if len(s) < 6 || !strings.EqualFold(s[:6], "PRAGMA") {
		return false
	}
	rest := strings.TrimRight(strings.TrimSpace(s[6:]), "; \t\n\r\f")
	if rest == "" || strings.Contains(rest, "=") {
		return false
	}
	parenIdx := strings.IndexByte(rest, '(')
	namePart := rest
	if parenIdx >= 0 {
		namePart = strings.TrimSpace(rest[:parenIdx])
	}
	if dotIdx := strings.LastIndexByte(namePart, '.'); dotIdx >= 0 {
		namePart = namePart[dotIdx+1:]
	}
	lower := strings.ToLower(strings.Trim(strings.TrimSpace(namePart), "\"`[]"))
	if lower == "" {
		return false
	}
	if parenIdx >= 0 {
		return introspectionPragmas[lower]
	}
	return introspectionPragmas[lower] || readSettingPragmas[lower]
}

func isReadOnlyTxSQL(query string) bool {
	stmts := splitSQLStatements(query)
	if len(stmts) == 0 {
		return true
	}
	for _, stmt := range stmts {
		toks := leadingSQLTokens(stmt, 3)
		if len(toks) == 0 {
			continue
		}
		switch toks[0] {
		case "SELECT", "VALUES", "EXPLAIN", "COMMIT", "END", "ROLLBACK", "SAVEPOINT", "RELEASE":
			continue
		case "WITH":
			verb := cteMainVerb(stmt)
			if verb != "SELECT" && verb != "VALUES" {
				return false
			}
		case "PRAGMA":
			if !isReadOnlyPragmaStmt(stmt) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func stripLeadingComments(sqlStr string) string {
	n := len(sqlStr)
	i := 0
	for i < n {
		for i < n && (sqlStr[i] == ' ' || sqlStr[i] == '\t' || sqlStr[i] == '\n' || sqlStr[i] == '\r' || sqlStr[i] == '\f') {
			i++
		}
		if i+1 < n && sqlStr[i] == '-' && sqlStr[i+1] == '-' {
			i += 2
			for i < n && sqlStr[i] != '\n' {
				i++
			}
		} else if i+1 < n && sqlStr[i] == '/' && sqlStr[i+1] == '*' {
			i += 2
			for i+1 < n && !(sqlStr[i] == '*' && sqlStr[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
		} else {
			break
		}
	}
	return sqlStr[i:]
}

func skipSQLWsComments(s string, i int) int {
	n := len(s)
	for i < n {
		b := s[i]
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' {
			i++
		} else if b == '-' && i+1 < n && s[i+1] == '-' {
			i += 2
			for i < n && s[i] != '\n' {
				i++
			}
		} else if b == '/' && i+1 < n && s[i+1] == '*' {
			i += 2
			for i+1 < n && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
		} else {
			break
		}
	}
	return i
}

func readSQLWord(s string, i int) (string, int) {
	n := len(s)
	if i >= n {
		return "", i
	}
	b := s[i]
	if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_') {
		return "", i
	}
	j := i + 1
	for j < n && ((s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9') || s[j] == '_') {
		j++
	}
	return strings.ToUpper(s[i:j]), j
}

func skipSQLIdent(s string, i int) int {
	n := len(s)
	if i >= n {
		return -1
	}
	b := s[i]
	if b == '"' || b == '`' {
		q := b
		i++
		for i < n {
			if s[i] == q {
				if i+1 < n && s[i+1] == q {
					i += 2
					continue
				}
				return i + 1
			}
			i++
		}
		return -1
	}
	if b == '[' {
		i++
		for i < n && s[i] != ']' {
			i++
		}
		if i >= n {
			return -1
		}
		return i + 1
	}
	w, j := readSQLWord(s, i)
	if w == "" {
		return -1
	}
	return j
}

func skipBalancedParens(s string, i int) int {
	n := len(s)
	if i >= n || s[i] != '(' {
		return -1
	}
	depth := 1
	i++
	for i < n && depth > 0 {
		b := s[i]
		if b == '-' && i+1 < n && s[i+1] == '-' {
			i += 2
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}
		if b == '/' && i+1 < n && s[i+1] == '*' {
			i += 2
			for i+1 < n && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				return -1
			}
			continue
		}
		if b == '\'' || b == '"' || b == '`' {
			q := b
			i++
			for i < n {
				if s[i] == q {
					if i+1 < n && s[i+1] == q {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}
		if b == '[' {
			i++
			for i < n && s[i] != ']' {
				i++
			}
			if i < n {
				i++
			}
			continue
		}
		if b == '(' {
			depth++
		} else if b == ')' {
			depth--
		}
		i++
	}
	if depth != 0 {
		return -1
	}
	return i
}

// cteMainVerb parses a SQLite `WITH [RECURSIVE] cte [(cols)] AS [[NOT] MATERIALIZED] (...), ... <VERB>`
// header and returns the uppercase main statement verb, or "" if malformed.
func cteMainVerb(sqlStr string) string {
	n := len(sqlStr)
	i := skipSQLWsComments(sqlStr, 0)
	w, j := readSQLWord(sqlStr, i)
	if w != "WITH" {
		return ""
	}
	i = skipSQLWsComments(sqlStr, j)
	if w, j = readSQLWord(sqlStr, i); w == "RECURSIVE" {
		i = skipSQLWsComments(sqlStr, j)
	}
	for {
		i = skipSQLIdent(sqlStr, i)
		if i < 0 {
			return ""
		}
		i = skipSQLWsComments(sqlStr, i)
		if i < n && sqlStr[i] == '(' {
			i = skipBalancedParens(sqlStr, i)
			if i < 0 {
				return ""
			}
			i = skipSQLWsComments(sqlStr, i)
		}
		w, j = readSQLWord(sqlStr, i)
		if w != "AS" {
			return ""
		}
		i = skipSQLWsComments(sqlStr, j)
		if w, j = readSQLWord(sqlStr, i); w == "NOT" {
			i = skipSQLWsComments(sqlStr, j)
			w2, j2 := readSQLWord(sqlStr, i)
			if w2 != "MATERIALIZED" {
				return ""
			}
			i = skipSQLWsComments(sqlStr, j2)
		} else if w == "MATERIALIZED" {
			i = skipSQLWsComments(sqlStr, j)
		}
		i = skipBalancedParens(sqlStr, i)
		if i < 0 {
			return ""
		}
		i = skipSQLWsComments(sqlStr, i)
		if i < n && sqlStr[i] == ',' {
			i = skipSQLWsComments(sqlStr, i+1)
			continue
		}
		break
	}
	verb, _ := readSQLWord(sqlStr, i)
	return verb
}

func isTriggerHeader(words []string) bool {
	if len(words) >= 2 && words[0] == "CREATE" && words[1] == "TRIGGER" {
		return true
	}
	if len(words) >= 3 && words[0] == "CREATE" && (words[1] == "TEMP" || words[1] == "TEMPORARY") && words[2] == "TRIGGER" {
		return true
	}
	return false
}

func splitSQLStatements(sqlStr string) []string {
	n := len(sqlStr)
	var out []string
	start := 0
	inSingle, inDouble, inBacktick, inBracket := false, false, false, false
	inLineComment, inBlockComment := false, false
	stmtWords := make([]string, 0, 4)
	isTriggerStmt := false
	inTriggerBody := false
	caseDepth := 0
	for i := 0; i < n; {
		b := sqlStr[i]
		if inLineComment {
			if b == '\n' {
				inLineComment = false
			}
			i++
			continue
		}
		if inBlockComment {
			if b == '*' && i+1 < n && sqlStr[i+1] == '/' {
				inBlockComment = false
				i += 2
			} else {
				i++
			}
			continue
		}
		if inSingle {
			if b == '\'' {
				if i+1 < n && sqlStr[i+1] == '\'' {
					i += 2
					continue
				}
				inSingle = false
			}
			i++
			continue
		}
		if inDouble {
			if b == '"' {
				if i+1 < n && sqlStr[i+1] == '"' {
					i += 2
					continue
				}
				inDouble = false
			}
			i++
			continue
		}
		if inBacktick {
			if b == '`' {
				if i+1 < n && sqlStr[i+1] == '`' {
					i += 2
					continue
				}
				inBacktick = false
			}
			i++
			continue
		}
		if inBracket {
			if b == ']' {
				inBracket = false
			}
			i++
			continue
		}
		if b == '-' && i+1 < n && sqlStr[i+1] == '-' {
			inLineComment = true
			i += 2
			continue
		}
		if b == '/' && i+1 < n && sqlStr[i+1] == '*' {
			inBlockComment = true
			i += 2
			continue
		}
		if b == '\'' {
			inSingle = true
			i++
			continue
		}
		if b == '"' {
			inDouble = true
			i++
			continue
		}
		if b == '`' {
			inBacktick = true
			i++
			continue
		}
		if b == '[' {
			inBracket = true
			i++
			continue
		}
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' {
			ws := i
			i++
			for i < n && ((sqlStr[i] >= 'a' && sqlStr[i] <= 'z') || (sqlStr[i] >= 'A' && sqlStr[i] <= 'Z') || (sqlStr[i] >= '0' && sqlStr[i] <= '9') || sqlStr[i] == '_') {
				i++
			}
			w := strings.ToUpper(sqlStr[ws:i])
			if len(stmtWords) < 4 {
				stmtWords = append(stmtWords, w)
				if !isTriggerStmt && isTriggerHeader(stmtWords) {
					isTriggerStmt = true
				}
			}
			if isTriggerStmt {
				if !inTriggerBody && w == "BEGIN" {
					inTriggerBody = true
					caseDepth = 0
				} else if inTriggerBody {
					if w == "CASE" {
						caseDepth++
					} else if w == "END" {
						if caseDepth > 0 {
							caseDepth--
						} else {
							inTriggerBody = false
						}
					}
				}
			}
			continue
		}
		if b == ';' && !inTriggerBody {
			seg := strings.TrimSpace(sqlStr[start:i])
			if strings.TrimSpace(stripLeadingComments(seg)) != "" {
				out = append(out, seg)
			}
			start = i + 1
			stmtWords = stmtWords[:0]
			isTriggerStmt = false
			inTriggerBody = false
			caseDepth = 0
		}
		i++
	}
	if tail := strings.TrimSpace(sqlStr[start:]); strings.TrimSpace(stripLeadingComments(tail)) != "" {
		out = append(out, tail)
	}
	return out
}

func leadingSQLTokens(sqlStr string, maxTokens int) []string {
	n := len(sqlStr)
	out := make([]string, 0, maxTokens)
	for i := 0; i < n && len(out) < maxTokens; {
		b := sqlStr[i]
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' {
			i++
		} else if b == '-' && i+1 < n && sqlStr[i+1] == '-' {
			i += 2
			for i < n && sqlStr[i] != '\n' {
				i++
			}
		} else if b == '/' && i+1 < n && sqlStr[i+1] == '*' {
			i += 2
			for i+1 < n && !(sqlStr[i] == '*' && sqlStr[i+1] == '/') {
				i++
			}
			i += 2
		} else if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' {
			s := i
			i++
			for i < n && ((sqlStr[i] >= 'a' && sqlStr[i] <= 'z') || (sqlStr[i] >= 'A' && sqlStr[i] <= 'Z') || (sqlStr[i] >= '0' && sqlStr[i] <= '9') || sqlStr[i] == '_') {
				i++
			}
			out = append(out, strings.ToUpper(sqlStr[s:i]))
		} else {
			break
		}
	}
	return out
}
