package cmd

import (
	"fmt"
	"strings"
)

const (
	congestionTypeBBR  = "bbr"
	congestionTypeReno = "reno"
)

// Keep short, ordinary names in configuration errors, but never echo
// arbitrary config text or allocate a lowercase copy of an unbounded input.
func checkCongestionName(field, value string) error {
	if len(value) > 32 {
		return fmt.Errorf("unsupported %s", field)
	}
	for _, c := range value {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return fmt.Errorf("unsupported %s", field)
		}
	}
	return nil
}

func normalizeCongestionType(congestionType string) (string, error) {
	if err := checkCongestionName("congestion type", congestionType); err != nil {
		return "", err
	}
	switch normalized := strings.ToLower(congestionType); normalized {
	case "", congestionTypeBBR:
		return congestionTypeBBR, nil
	case congestionTypeReno:
		return congestionTypeReno, nil
	default:
		return "", fmt.Errorf("unsupported congestion type %q", congestionType)
	}
}

func normalizeBBRProfile(profile string) (string, error) {
	if err := checkCongestionName("BBR profile", profile); err != nil {
		return "", err
	}
	switch normalized := strings.ToLower(profile); normalized {
	case "", "standard":
		return "standard", nil
	case "conservative", "aggressive":
		return normalized, nil
	default:
		return "", fmt.Errorf("unsupported BBR profile %q", profile)
	}
}
