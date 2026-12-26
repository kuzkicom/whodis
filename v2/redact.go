package whodis

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/Alex9001/whodis/v2/internal/privacy"
)

// RedactionOptions allows sharing clients to hide even public resolver
// identities, public security contact links and free-form registry extras.
type RedactionOptions struct {
	HideResolvers    bool
	OmitContactLinks bool
	OmitExtras       bool
}

// RedactForExport detaches the serialized fields before redacting them. An
// unencodable report is an error, never a reason to edit or return its source.
func RedactForExport[T Report | BatchReport | BatchResult](input T, options RedactionOptions) (T, error) {
	var clone, zero T
	payload, err := json.Marshal(input)
	if err != nil {
		return zero, fmt.Errorf("could not copy report for redaction: %w", err)
	}
	if err := json.Unmarshal(payload, &clone); err != nil {
		return zero, fmt.Errorf("could not prepare redacted report: %w", err)
	}
	options.redactPrivacyValue(reflect.ValueOf(&clone).Elem(), "")
	return clone, nil
}

// RedactReport removes contact details, raw data and local endpoints from a
// detached report. It returns a zero value on error. Use RedactForExport for
// explicit error handling.
func RedactReport(report Report) Report {
	redacted, _ := RedactForExport(report, RedactionOptions{})
	return redacted
}

// RedactBatchReport applies RedactReport's policy to a complete batch.
func RedactBatchReport(batch BatchReport) BatchReport {
	redacted, _ := RedactForExport(batch, RedactionOptions{})
	return redacted
}

var (
	privacyEmailPattern = regexp.MustCompile(`(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b`)
	privacyPhonePattern = regexp.MustCompile(`(^\+[0-9][0-9 ()./-]{6,}[0-9]$)|(^[0-9]{3}[ .-][0-9]{3}[ .-][0-9]{4}$)`)
)

func redactExtraContactFields(extras map[string][]string) {
	for rawKey, values := range extras {
		key := strings.ToLower(rawKey)
		contactKey := strings.Contains(key, "email") || strings.Contains(key, "mail") || strings.Contains(key, "phone") ||
			strings.Contains(key, "tel") || strings.Contains(key, "fax") || strings.Contains(key, "address") ||
			strings.Contains(key, "postal") || strings.Contains(key, "street")
		kept := make([]string, 0, len(values))
		for _, value := range values {
			if !contactKey && !sensitivePrivacyName(normalizePrivacyName(rawKey)) && !contactValueIsPrivate(value) {
				kept = append(kept, value)
			}
		}
		if len(kept) == 0 {
			delete(extras, rawKey)
		} else {
			extras[rawKey] = kept
		}
	}
}

func contactValueIsPrivate(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "mailto:") || strings.HasPrefix(lower, "tel:") {
		return true
	}
	if privacyEmailPattern.MatchString(value) {
		return true
	}
	if strings.Contains(lower, "://") {
		return false
	}
	return privacyPhonePattern.MatchString(value)
}

func redactSecurityTXT(profile *SecurityTxtProfile) {
	if profile == nil {
		return
	}
	kept := profile.Contact[:0]
	for _, contact := range profile.Contact {
		if !contactValueIsPrivate(contact) {
			kept = append(kept, contact)
		}
	}
	if len(kept) == 0 {
		profile.Contact = nil
	} else {
		profile.Contact = append([]string(nil), kept...)
	}
}

var (
	privacySecretPattern = regexp.MustCompile(`(?i)\b(authorization|api[-_ ]?key|(?:[a-z0-9]+[-_])*token|secret|password|cookie|x-otx-api-key)\b(\s*[:=]\s*)([^\r\n]+)`)
	privacyBearerPattern = regexp.MustCompile(`(?i)\bbearer\s+[^\s;,]+`)
	privacyURLPattern    = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)
)

func (options RedactionOptions) redactPrivacyValue(value reflect.Value, context string) {
	if !value.IsValid() {
		return
	}
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !value.IsNil() {
			options.redactPrivacyValue(value.Elem(), context)
		}
	case reflect.Struct:
		if value.Type() == reflect.TypeFor[time.Time]() {
			return
		}
		options.redactPrivacyStruct(value)
		valueType := value.Type()
		for index := 0; index < value.NumField(); index++ {
			if valueType.Field(index).PkgPath == "" {
				options.redactPrivacyValue(value.Field(index), valueType.Field(index).Name)
			}
		}
	case reflect.Slice, reflect.Array:
		options.redactPrivacySlice(value, context)
	case reflect.Map:
		options.redactPrivacyMap(value, context)
	case reflect.String:
		if value.CanSet() {
			value.SetString(options.redactPrivacyString(value.String(), context))
		}
	}
}

func (options RedactionOptions) redactPrivacyStruct(value reflect.Value) {
	if !value.CanAddr() || !value.Addr().CanInterface() {
		return
	}
	switch field := value.Addr().Interface().(type) {
	case *Object:
		if options.OmitExtras {
			field.Extras = nil
		} else {
			redactExtraContactFields(field.Extras)
		}
	case *Entity:
		field.Address = nil
		field.Phone = ""
		field.Email = ""
	case *InvestigationEvidence:
		if sensitivePrivacyName(normalizePrivacyName(field.Field)) && field.Value != "" {
			field.Value = "[redacted]"
		}
	case *SecurityTxtProfile:
		if options.OmitContactLinks {
			field.Contact = nil
		} else {
			redactSecurityTXT(field)
		}
	}
}

func (options RedactionOptions) redactPrivacySlice(value reflect.Value, context string) {
	if value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.Uint8 && normalizePrivacyName(context) == "raw" {
		if value.CanSet() {
			value.SetZero()
		}
		return
	}
	for index := 0; index < value.Len(); index++ {
		options.redactPrivacyValue(value.Index(index), context)
	}
}

func (options RedactionOptions) redactPrivacyMap(value reflect.Value, context string) {
	if value.IsNil() {
		return
	}
	iterator := value.MapRange()
	for iterator.Next() {
		key := iterator.Key()
		childContext := context
		if key.Kind() == reflect.String {
			childContext = key.String()
		}
		element := reflect.New(value.Type().Elem()).Elem()
		element.Set(iterator.Value())
		options.redactPrivacyValue(element, childContext)
		value.SetMapIndex(key, element)
	}
}

func (options RedactionOptions) redactPrivacyString(value, context string) string {
	if value == "" {
		return value
	}
	normalizedContext := normalizePrivacyName(context)
	if normalizedContext == "raw" {
		return ""
	}
	if normalizedContext == "contact" && strings.HasPrefix(strings.ToLower(value), "https://") {
		return privacyEmailPattern.ReplaceAllString(sanitizePrivacyURL(value), "[redacted-email]")
	}
	trimmed := strings.TrimSpace(value)
	lower := strings.ToLower(trimmed)
	if sensitivePrivacyName(normalizedContext) || privacyPhonePattern.MatchString(trimmed) ||
		strings.HasPrefix(lower, "tel:") || strings.HasPrefix(lower, "mailto:") {
		return "[redacted]"
	}
	if normalizedContext == "resolver" || normalizedContext == "resolvers" {
		if value == "system" || value == "authoritative" {
			return value
		}
		if options.HideResolvers {
			return "[redacted-endpoint]"
		}
	}
	value = privacyURLPattern.ReplaceAllStringFunc(value, sanitizePrivacyURL)
	value = privacyEmailPattern.ReplaceAllString(value, "[redacted-email]")
	value = privacySecretPattern.ReplaceAllString(value, "${1}${2}[redacted]")
	value = privacyBearerPattern.ReplaceAllString(value, "Bearer [redacted]")
	if endpointPrivacyContext(normalizedContext) {
		return sanitizePrivacyEndpoint(value)
	}
	return value
}

func normalizePrivacyName(value string) string {
	value = strings.ToLower(value)
	var normalized strings.Builder
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			normalized.WriteRune(character)
		}
	}
	return normalized.String()
}

func sensitivePrivacyName(normalized string) bool {
	for _, marker := range []string{"contact", "email", "phone", "postaladdress", "authorization", "apikey", "token", "secret", "password", "cookie"} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	return false
}

func endpointPrivacyContext(normalized string) bool {
	switch normalized {
	case "endpoint", "alternates", "authority", "resolver", "resolvers", "server", "url", "finalurl", "canonicalurl", "cloudsource", "originsource":
		return true
	default:
		return false
	}
}

func sanitizePrivacyEndpoint(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return value
	}
	if strings.Contains(trimmed, "://") {
		return sanitizePrivacyURL(trimmed)
	}
	host := trimmed
	if parsedHost, _, err := net.SplitHostPort(trimmed); err == nil {
		host = parsedHost
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if privacy.PrivateOrLocalHost(host) {
		return "[redacted]"
	}
	return value
}

func sanitizePrivacyURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "[redacted]"
	}
	if parsed.Scheme == "sdns" || parsed.Scheme == "dnscrypt" || privacy.PrivateOrLocalHost(parsed.Hostname()) {
		return "[redacted]"
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	parsed.RawFragment = ""
	return parsed.String()
}
