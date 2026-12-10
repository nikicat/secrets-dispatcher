---
status: todo
deps: [Thkcrq]
tags: [httpproxy, presets]
---

# The presets write a labelled line per shown field by hand

## Goal

The presets' description templates repeat `{{with .X}}Label: {{.}}\n{{end}}`
13 times (`docs/presets/github.yaml`, `slack.yaml`). Each re-derives the
default description, a line per non-empty shown field, only with a capitalised
label. Done when the presets say a field's label once and most description
templates go.

## Options

- A shown field carries an optional label (`show: [{state: State}]`), and the
  default description uses it. Removes the templates rather than shortening
  them.
- A template function `line "State" .state`.

Both change the config language, and Thkcrq reworks where templates live, so
decide there.

Found by unsmell run 20261210-125943 (findings b4-8, cross-2).
