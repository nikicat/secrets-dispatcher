package config

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"

	"github.com/nikicat/secrets-dispatcher/docs/presets"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	dbustypes "github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
)

// The name of a preset that ships in the binary, such as github (ADR 0023).
type PresetName string

// Errors when the binary has no preset of the name.
func (n *PresetName) UnmarshalText(text []byte) error {
	if _, err := fs.Stat(presets.Files, string(text)+".yaml"); err != nil {
		return fmt.Errorf("no preset %q", text)
	}
	*n = PresetName(text)
	return nil
}

// An API of the config, written out in full or named by its preset (ADR 0023).
type HTTPAPIEntry struct{ entry apiEntry }

type apiEntry interface {
	// Returns the entry's API, with its preset's rules when it names one.
	served() (servedAPI, error)
}

// An API written out in full.
type fullAPI httpproxy.APIConfig

// A preset's API with the config's additions. It has no name, since the
// preset's rules match the name the preset gives (ADR 0023).
type presetEntry struct {
	Preset     PresetName                                      `yaml:"preset"`
	Hosts      []approval.HTTPHost                             `yaml:"hosts,omitempty"`
	Routes     []httpproxy.Route                               `yaml:"routes,omitempty"`
	Secret     dbustypes.Attributes                            `yaml:"secret,omitempty"`
	Operations []httpproxy.Operation                           `yaml:"operations,omitempty"`
	Lookups    map[httpproxy.LookupName]httpproxy.LookupConfig `yaml:"lookups,omitempty"`
}

// Decodes the entry as presetEntry when it has a preset key, else as fullAPI.
// Errors when the entry has a key its variant lacks, or a preset with no name.
// The yaml.v2 form keeps the file's KnownFields, which node.Decode drops.
func (e *HTTPAPIEntry) UnmarshalYAML(decode func(any) error) error {
	var keys map[string]any
	if err := decode(&keys); err != nil {
		return err
	}
	var err error
	if name, ok := keys["preset"]; ok {
		if name == nil {
			return errors.New("preset: no name")
		}
		e.entry, err = decodeAs[presetEntry](decode)
	} else {
		e.entry, err = decodeAs[fullAPI](decode)
	}
	return err
}

func decodeAs[E apiEntry](decode func(any) error) (apiEntry, error) {
	var e E
	err := decode(&e)
	return e, err
}

func (e HTTPAPIEntry) MarshalYAML() (any, error) { return e.entry, nil }

type HTTPAPIEntries []HTTPAPIEntry

type servedAPIs struct {
	apis  httpproxy.APIConfigs
	rules []approval.ConfigRule
}

// Returns the entries' APIs and the given rules, with the rules of the entries'
// presets added. A preset's deny rules come first and its other rules last
// (ADR 0023). Errors as presetEntry.served does, naming the entry.
func (es HTTPAPIEntries) resolve(own []approval.ConfigRule) (servedAPIs, error) {
	var apis httpproxy.APIConfigs
	var presetRules []approval.ConfigRule
	for i, e := range es {
		p, err := e.entry.served()
		if err != nil {
			return servedAPIs{}, fmt.Errorf("http_apis[%d]: %w", i, err)
		}
		apis = append(apis, p.api)
		presetRules = append(presetRules, p.rules...)
	}
	isDeny := func(r approval.ConfigRule) bool { return r.Action == approval.RuleDeny }
	others := slices.DeleteFunc(slices.Clone(presetRules), isDeny)
	deny := slices.DeleteFunc(presetRules, func(r approval.ConfigRule) bool { return !isDeny(r) })
	return servedAPIs{apis, slices.Concat(deny, own, others)}, nil
}

func (a fullAPI) served() (servedAPI, error) { return servedAPI{httpproxy.APIConfig(a), nil}, nil }

// Errors as loadPreset and mergedInto do, naming the preset.
func (e presetEntry) served() (servedAPI, error) {
	p, err := loadPreset(e.Preset)
	if err == nil {
		p.api, err = e.mergedInto(p.api)
	}
	if err != nil {
		return servedAPI{}, fmt.Errorf("preset %s: %w", e.Preset, err)
	}
	return p, nil
}

// Returns the preset's API with the entry's additions. Errors when the entry
// adds an operation or lookup that the preset already has.
func (e presetEntry) mergedInto(api httpproxy.APIConfig) (httpproxy.APIConfig, error) {
	if e.Hosts != nil {
		api.Hosts = e.Hosts
	}
	if e.Routes != nil {
		api.Routes = e.Routes
	}
	if e.Secret != nil {
		api.Secret = e.Secret
	}
	for _, op := range e.Operations {
		if slices.ContainsFunc(api.Operations, func(o httpproxy.Operation) bool { return o.Name == op.Name }) {
			return api, fmt.Errorf("operation %s: the preset has one", op.Name)
		}
	}
	api.Operations = append(api.Operations, e.Operations...)
	if len(e.Lookups) > 0 {
		lookups := maps.Clone(api.Lookups)
		if lookups == nil {
			lookups = map[httpproxy.LookupName]httpproxy.LookupConfig{}
		}
		for name, l := range e.Lookups {
			if _, ok := lookups[name]; ok {
				return api, fmt.Errorf("lookup %s: the preset has one", name)
			}
			lookups[name] = l
		}
		api.Lookups = lookups
	}
	return api, nil
}

type servedAPI struct {
	api   httpproxy.APIConfig
	rules []approval.ConfigRule
}

// A preset's file: one API written out in full, and its rules.
type presetFile struct {
	Serve struct {
		HTTPAPIs []fullAPI             `yaml:"http_apis"`
		Rules    []approval.ConfigRule `yaml:"rules"`
	} `yaml:"serve"`
}

// Returns the embedded preset of the name. Errors when its file is not one API
// written out in full.
func loadPreset(name PresetName) (servedAPI, error) {
	data, err := fs.ReadFile(presets.Files, string(name)+".yaml")
	if err != nil {
		return servedAPI{}, err
	}
	f, err := parseStrict[presetFile](data)
	if err != nil {
		return servedAPI{}, err
	}
	if len(f.Serve.HTTPAPIs) != 1 {
		return servedAPI{}, errors.New("declares no single API")
	}
	return servedAPI{httpproxy.APIConfig(f.Serve.HTTPAPIs[0]), f.Serve.Rules}, nil
}
