package transport

import (
	"fmt"
	"net/url"
)

// DeviceStatus is what the server knows about this device: its resolved
// identity confidence, what that permits, and its control compliance.
//
// Exposed on the agent so an operator standing at the machine can answer
// "is this device trusted, and why not?" without needing console access.
type DeviceStatus struct {
	DeviceID   string `json:"deviceId"`
	Hostname   string `json:"hostname"`
	Platform   string `json:"platform"`
	Confidence struct {
		Score         float64 `json:"score"`
		Band          string  `json:"band"`
		Meaning       string  `json:"meaning"`
		BaseScore     float64 `json:"baseScore"`
		Contributions []struct {
			Label    string  `json:"label"`
			Score    float64 `json:"score"`
			Weight   float64 `json:"weight"`
			Weighted float64 `json:"weighted"`
		} `json:"contributions"`
		Adjustments []struct {
			Label  string  `json:"label"`
			Delta  float64 `json:"delta"`
			Reason string  `json:"reason"`
		} `json:"adjustments"`
	} `json:"confidence"`
	Automation struct {
		MayAutomate    bool   `json:"mayAutomate"`
		MayAutoContain bool   `json:"mayAutoContain"`
		Reason         string `json:"reason"`
	} `json:"automation"`
	Compliance struct {
		Total         int `json:"total"`
		Pass          int `json:"pass"`
		Fail          int `json:"fail"`
		Error         int `json:"error"`
		NotApplicable int `json:"notApplicable"`
		FailingActive int `json:"failingActive"`
	} `json:"compliance"`
	Failing []struct {
		RuleID   string `json:"ruleId"`
		Name     string `json:"name"`
		Severity string `json:"severity"`
		Reason   string `json:"reason"`
	} `json:"failing"`
}

// Status fetches this device's server-side assessment.
//
// Uses the device-scoped endpoint rather than a user session: the agent
// authenticates as the device it already is, and can read only its own record.
func (c *Client) Status(deviceID string) (*DeviceStatus, error) {
	var status DeviceStatus
	path := fmt.Sprintf("/api/v1/agent/status/%s", url.PathEscape(deviceID))
	if err := c.get(path, &status); err != nil {
		return nil, err
	}
	return &status, nil
}
