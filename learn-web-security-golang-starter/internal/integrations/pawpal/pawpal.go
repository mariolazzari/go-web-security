package pawpal

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"strconv"

	"crypto/subtle"
)

type WebhookOutcome string

const (
	WebhookUnauthorized WebhookOutcome = "unauthorized"
	WebhookMalformed    WebhookOutcome = "malformed"
	WebhookApproved     WebhookOutcome = "approved"
)

const maxSafeOrderID int64 = 9007199254740991

type WebhookVerification struct {
	Outcome WebhookOutcome
	OrderID int64
}

func CreateCheckoutURL(orderID int64) string {
	return fmt.Sprintf("https://pawpal.example/checkout?orderId=%d", orderID)
}

func VerifyWebhook(providedKey, expectedKey string, payload any) WebhookVerification {
	if len(providedKey) != len(expectedKey) ||
		subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
		return WebhookVerification{Outcome: WebhookUnauthorized}
	}

	payloadRecord, ok := payload.(map[string]any)
	if !ok {
		return WebhookVerification{Outcome: WebhookMalformed}
	}

	status, ok := payloadRecord["status"].(string)
	if !ok || status != "approved" {
		return WebhookVerification{Outcome: WebhookMalformed}
	}

	orderID, ok := parseSafeOrderID(payloadRecord["orderId"])
	if !ok {
		return WebhookVerification{Outcome: WebhookMalformed}
	}

	return WebhookVerification{
		Outcome: WebhookApproved,
		OrderID: orderID,
	}
}

func parseSafeOrderID(value any) (int64, bool) {
	switch number := value.(type) {
	case json.Number:
		rational, ok := new(big.Rat).SetString(number.String())
		if !ok || !rational.IsInt() {
			return 0, false
		}

		integer := rational.Num()
		if !integer.IsInt64() || integer.Sign() <= 0 || integer.Int64() > maxSafeOrderID {
			return 0, false
		}

		return integer.Int64(), true

	case float64:
		if math.IsNaN(number) ||
			math.IsInf(number, 0) ||
			number <= 0 ||
			number > float64(maxSafeOrderID) ||
			math.Trunc(number) != number {
			return 0, false
		}

		return int64(number), true

	case int:
		if number <= 0 || int64(number) > maxSafeOrderID {
			return 0, false
		}
		return int64(number), true

	case int64:
		if number <= 0 || number > maxSafeOrderID {
			return 0, false
		}
		return number, true

	case string:
		parsed, err := strconv.ParseInt(number, 10, 64)
		if err != nil || parsed <= 0 || parsed > maxSafeOrderID {
			return 0, false
		}
		return parsed, true

	default:
		return 0, false
	}
}
