package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/UnlistedRnD/mcplibrary-check/run"
)

type steps []struct {
	Uses string            `yaml:"uses"`
	Env  map[string]string `yaml:"env"`
	With map[string]any    `yaml:"with"`
}

type definition struct {
	Inputs  map[string]struct{ Description string }        `yaml:"inputs"`
	Outputs map[string]struct{ Description, Value string } `yaml:"outputs"`
	Runs    struct{ Steps steps }                          `yaml:"runs"`
}

func load(t *testing.T, path string, into any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(b, into); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// TestActionFile makes sure that action.yml hands over each input under the name that the program reads.
func TestActionFile(t *testing.T) {
	var d definition
	load(t, "../../action.yml", &d)
	source, err := os.ReadFile("action.go")
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for _, m := range regexp.MustCompile(`"(INPUT_[A-Z_]+)"`).FindAllStringSubmatch(string(source), -1) {
		read[m[1]] = true
	}
	delete(read, "INPUT_PUBLISH") // comes back into action.yml when www.mcplibrary.io is open
	env := d.Runs.Steps[len(d.Runs.Steps)-1].Env
	if len(d.Inputs) == 0 || len(env) != len(d.Inputs) || len(read) != len(d.Inputs) {
		t.Errorf("inputs %d, handed over %v, read %v", len(d.Inputs), env, read)
	}
	for name, in := range d.Inputs {
		variable := "INPUT_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
		if in.Description == "" || env[variable] != "${{ inputs."+name+" }}" || !read[variable] {
			t.Errorf("%s: %q, read: %v", name, env[variable], read[variable])
		}
	}
	for name, out := range d.Outputs {
		if out.Value != "${{ steps.check.outputs."+name+" }}" || !strings.Contains(string(source), `"`+name+`": `) {
			t.Errorf("output %s: %s", name, out.Value)
		}
	}
}

func TestExamples(t *testing.T) {
	var d definition
	load(t, "../../action.yml", &d)
	for _, name := range []string{"github.yml"} {
		var w struct {
			Jobs map[string]struct{ Steps steps } `yaml:"jobs"`
		}
		load(t, filepath.Join("../../examples", name), &w)
		used := false
		for _, j := range w.Jobs {
			for _, s := range j.Steps {
				if !strings.HasPrefix(s.Uses, "UnlistedRnD/mcplibrary-check@") {
					continue
				}
				used = true
				for input := range s.With {
					if _, ok := d.Inputs[input]; !ok {
						t.Errorf("%s: the action has no input %s", name, input)
					}
				}
			}
		}
		if !used {
			t.Errorf("%s does not use the action", name)
		}
	}
	load(t, "../../examples/gitlab.yml", &map[string]any{})
	b, err := os.ReadFile("../../examples/settings.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := run.Parse(b, func(string) (string, bool) { return "x", true })
	if err != nil || len(c.Tests) != 3 || !slices.Equal(c.Logins, []string{"reader"}) {
		t.Errorf("%+v %v", c, err)
	}
}
