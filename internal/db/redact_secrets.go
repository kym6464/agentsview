package db

import "go.kenn.io/agentsview/internal/secrets"

// RedactMessageSecrets returns a copy of m with every secret-shaped span
// masked in its user-visible text fields: message content, dialogue text,
// thinking text, and each tool call's input/output payloads (InputJSON,
// ResultContent, and every ResultEvent's Content). A message has no known
// match offset to window around, so the whole-string secrets.Redact scan is
// used. Tool payloads go through secrets.RedactJSON, which scans decoded
// strings so JSON escapes cannot hide a secret. Search context, session HTML
// and Markdown exports, and session pushes use it. m.ToolResults is not
// touched: it is a transient parse-time field (json:"-") that no transport
// response or push carries.
func RedactMessageSecrets(m Message) Message {
	m.Content = secrets.Redact(m.Content)
	m.ThinkingText = secrets.Redact(m.ThinkingText)
	if m.DialogueText != nil {
		m.DialogueText = new(secrets.Redact(*m.DialogueText))
	}
	if len(m.ToolCalls) == 0 {
		return m
	}
	toolCalls := make([]ToolCall, len(m.ToolCalls))
	for i, tc := range m.ToolCalls {
		tc.InputJSON = secrets.RedactJSON(tc.InputJSON)
		tc.ResultContent = secrets.RedactJSON(tc.ResultContent)
		if len(tc.ResultEvents) > 0 {
			events := make([]ToolResultEvent, len(tc.ResultEvents))
			for j, ev := range tc.ResultEvents {
				ev.Content = secrets.RedactJSON(ev.Content)
				events[j] = ev
			}
			tc.ResultEvents = events
		}
		toolCalls[i] = tc
	}
	m.ToolCalls = toolCalls
	return m
}

// RedactSessionSecrets returns a copy of s with secret-shaped spans masked in
// the session's title fields, which repeat transcript text.
func RedactSessionSecrets(s Session) Session {
	for _, field := range []**string{&s.FirstMessage, &s.DisplayName, &s.SessionName} {
		if *field != nil {
			*field = new(secrets.Redact(**field))
		}
	}
	return s
}
