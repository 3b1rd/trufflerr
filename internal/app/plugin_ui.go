package app

import (
	"context"

	"trufflerr/internal/plugin"
)

func (u *ui) pluginsFolder() *menuItem {
	item := folder("Plugins", iconPlug)
	item.value = func() string {
		if u.plugins == nil {
			return "0"
		}
		return formatCount(uint64(u.plugins.Count()))
	}
	item.childrenFn = func() []*menuItem {
		if u.plugins == nil {
			return noNetworkData("Plugins unavailable")
		}
		if err := u.plugins.Reload(); err != nil {
			return []*menuItem{errorRow("Plugin scan failed")}
		}
		infos := u.plugins.List()
		if len(infos) == 0 {
			return noNetworkData("No plugins found")
		}
		items := make([]*menuItem, 0, len(infos))
		for _, info := range infos {
			plugin := info
			entry := folder(plugin.Name, iconPlug)
			entry.childrenFn = func() []*menuItem {
				return u.pluginInfoItems(plugin)
			}
			items = append(items, entry)
		}
		return items
	}
	return item
}

func (u *ui) pluginInfoItems(plugin plugin.Info) []*menuItem {
	items := []*menuItem{
		valueItem(iconDot, "Version", func() string { return plugin.Version }),
	}
	if plugin.Description != "" {
		description := plugin.Description
		items = append(items, valueItem(iconDot, "About", func() string { return description }))
	}
	for _, action := range plugin.Actions {
		actionInfo := action
		folder := folder(actionInfo.Name, iconBolt)
		folder.value = func() string {
			state := u.plugins.Status(plugin.ID, actionInfo.ID)
			switch {
			case state.Running:
				return "RUN"
			case state.Error != "":
				return "ERR"
			case !state.RanAt.IsZero():
				return "DONE"
			default:
				return "READY"
			}
		}
		folder.childrenFn = func() []*menuItem {
			return u.pluginActionItems(plugin.ID, actionInfo)
		}
		items = append(items, folder)
	}
	return items
}

func (u *ui) pluginActionItems(pluginID string, actionInfo plugin.ActionInfo) []*menuItem {
	state := u.plugins.Status(pluginID, actionInfo.ID)
	run := &menuItem{
		icon: staticIcon(iconPlay), label: "Run plugin",
		value: func() string {
			if u.plugins.Status(pluginID, actionInfo.ID).Running {
				return "RUNNING"
			}
			return "RUN"
		},
		hint: "OK:run plugin",
		do: func(a action) {
			if a != actPress || u.plugins.Status(pluginID, actionInfo.ID).Running {
				return
			}
			input, err := pluginInput(actionInfo.Input, nil)
			if err != nil {
				u.setNotice("PLUGIN INPUT ERROR")
				return
			}
			u.setNotice("PLUGIN RUNNING")
			go func() {
				response, runErr := u.plugins.Run(context.Background(), pluginID, actionInfo.ID, input)
				if u.pluginDone != nil {
					completion := pluginCompletion{PluginID: pluginID, ActionID: actionInfo.ID, Response: response, Err: runErr}
					select {
					case u.pluginDone <- completion:
					default:
					}
				}
			}()
		},
	}
	items := []*menuItem{
		run,
		valueItem(iconDot, "Status", func() string {
			current := u.plugins.Status(pluginID, actionInfo.ID)
			switch {
			case current.Running:
				return "RUNNING"
			case current.Error != "":
				return "ERROR"
			case !current.RanAt.IsZero():
				return "COMPLETE"
			default:
				return "READY"
			}
		}),
	}
	if state.Error != "" {
		errText := state.Error
		items = append(items, valueItem(iconWarn, "Error", func() string { return errText }))
	}
	if state.Response.Message != "" {
		message := state.Response.Message
		items = append(items, valueItem(iconDot, "Message", func() string { return message }))
	}
	for _, result := range state.Response.Items {
		item := result
		items = append(items, valueItem(iconDot, item.Title, func() string { return item.Detail }))
	}
	if state.RanAt.IsZero() && state.Error == "" {
		items = append(items, emptyRow("No results yet", "-"))
	}
	return items
}
