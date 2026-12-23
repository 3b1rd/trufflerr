package app

import (
	"encoding/json"
	"errors"
	"fmt"

	"trufflerr/internal/plugin"
)

type pluginCompletion struct {
	PluginID string
	ActionID string
	Response plugin.Response
	Err      error
}

func pluginInput(mode string, supplied json.RawMessage) (json.RawMessage, error) {
	switch mode {
	case "", "none":
		return json.RawMessage(`{}`), nil
	case "access_points":
		return json.Marshal(map[string]any{"access_points": liveAPs.Snapshot(APSortSignal)})
	case "json":
		if len(supplied) == 0 {
			return json.RawMessage(`{}`), nil
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(supplied, &object); err != nil || object == nil {
			return nil, errors.New("plugin input must be a JSON object")
		}
		return supplied, nil
	default:
		return nil, fmt.Errorf("unsupported plugin input mode %q", mode)
	}
}
