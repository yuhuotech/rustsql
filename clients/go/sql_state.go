package rustsql

import "strings"

func (c *Conn) updateTxState(query string) {
	for _, stmt := range splitSQLStatements(query) {
		toks := leadingSQLTokens(stmt, 4)
		if len(toks) == 0 {
			continue
		}
		switch toks[0] {
		case "BEGIN":
			c.inTx = true
			c.explicitTx = true
		case "COMMIT", "END":
			c.inTx = false
			c.explicitTx = false
			c.savepointDepth = 0
			c.readOnlyTx = false
		case "SAVEPOINT":
			c.inTx = true
			c.savepointDepth++
		case "RELEASE":
			if c.savepointDepth > 0 {
				c.savepointDepth--
			}
			if !c.explicitTx && c.savepointDepth == 0 {
				c.inTx = false
			}
		case "ROLLBACK":
			isTo := len(toks) >= 2 && toks[1] == "TO"
			if !isTo && len(toks) >= 3 && toks[1] == "TRANSACTION" && toks[2] == "TO" {
				isTo = true
			}
			if !isTo {
				c.inTx = false
				c.explicitTx = false
				c.savepointDepth = 0
				c.readOnlyTx = false
			}
		}
	}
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
			// Reject CTE containing write keywords outside quotes/comments
			if sqlContainsWriteKeyword(stmt) {
				return false
			}
		case "PRAGMA":
			if strings.Contains(stmt, "=") {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func sqlContainsWriteKeyword(sqlStr string) bool {
	n := len(sqlStr)
	for i := 0; i < n; {
		b := sqlStr[i]
		if b == '-' && i+1 < n && sqlStr[i+1] == '-' {
			i += 2
			for i < n && sqlStr[i] != '\n' {
				i++
			}
			continue
		}
		if b == '/' && i+1 < n && sqlStr[i+1] == '*' {
			i += 2
			for i+1 < n && !(sqlStr[i] == '*' && sqlStr[i+1] == '/') {
				i++
			}
			i += 2
			continue
		}
		if b == '\'' || b == '"' || b == '`' {
			q := b
			i++
			for i < n {
				if sqlStr[i] == q {
					if i+1 < n && sqlStr[i+1] == q {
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
			for i < n && sqlStr[i] != ']' {
				i++
			}
			i++
			continue
		}
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' {
			start := i
			i++
			for i < n && ((sqlStr[i] >= 'a' && sqlStr[i] <= 'z') || (sqlStr[i] >= 'A' && sqlStr[i] <= 'Z') || (sqlStr[i] >= '0' && sqlStr[i] <= '9') || sqlStr[i] == '_') {
				i++
			}
			switch strings.ToUpper(sqlStr[start:i]) {
			case "INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "DROP", "ALTER", "ATTACH", "DETACH", "VACUUM":
				return true
			}
			continue
		}
		i++
	}
	return false
}

func splitSQLStatements(sqlStr string) []string {
	n := len(sqlStr)
	var out []string
	start := 0
	inSingle, inDouble, inBacktick, inBracket := false, false, false, false
	inLineComment, inBlockComment := false, false
	sawCreate, sawTrigger := false, false
	triggerDepth, caseDepth := 0, 0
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
			if triggerDepth == 0 {
				if !sawCreate && w == "CREATE" {
					sawCreate = true
				} else if sawCreate && !sawTrigger && w == "TRIGGER" {
					sawTrigger = true
				} else if sawTrigger && w == "BEGIN" {
					triggerDepth = 1
				}
			} else if w == "CASE" {
				caseDepth++
			} else if w == "END" {
				if caseDepth > 0 {
					caseDepth--
				} else {
					triggerDepth = 0
					sawCreate = false
					sawTrigger = false
				}
			}
			continue
		}
		if b == ';' && triggerDepth == 0 {
			seg := strings.TrimSpace(sqlStr[start:i])
			if seg != "" {
				out = append(out, seg)
			}
			start = i + 1
			sawCreate, sawTrigger = false, false
			caseDepth = 0
		}
		i++
	}
	if tail := strings.TrimSpace(sqlStr[start:]); tail != "" {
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
