package remediation

import (
	"gopkg.in/yaml.v3"
)

// RebuildNoCacheInput is the input of a workflow's workflow_dispatch trigger
// that asks it to build without its cache. A workflow that keeps a build
// cache declares it; a request made for the Dockerfile's update of the OS
// packages sets it to "true" when the workflow declares it, and carries no
// input when it does not.
const RebuildNoCacheInput = "no_cache"

// maxWorkflowBytes is the size up to which a workflow file is read for its
// inputs. A larger file counts as one that declares none.
const maxWorkflowBytes = 1 << 20

// workflowTakesNoCache reports whether the workflow file declares the input
// RebuildNoCacheInput under on.workflow_dispatch.inputs, as a boolean or a
// string (the type an input has when none is written). An input of another
// type would not take "true", so it counts as not declared, and so does
// anything that is not written in this form: a file that is not YAML, a
// trigger given as a word or a list, which has no inputs.
//
// Only the place of the declaration is read. Nothing in the file is run or
// expanded, and nothing in it names what a request carries: the name and the
// value of the input are fixed here.
func workflowTakesNoCache(content []byte) bool {
	if len(content) > maxWorkflowBytes {
		return false
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return false
	}
	input, ok := doc.Content[0], true
	for _, key := range []string{"on", "workflow_dispatch", "inputs", RebuildNoCacheInput} {
		if input, ok = yamlMapValue(input, key); !ok {
			return false
		}
	}
	typ, ok := yamlMapValue(input, "type")
	if !ok {
		// An input declared without a type, with or without other settings.
		return true
	}
	typ = yamlResolve(typ)
	return typ != nil && typ.Kind == yaml.ScalarNode && (typ.Value == "boolean" || typ.Value == "string")
}

// yamlResolve follows the aliases of a node to what they stand for, nil when
// they lead nowhere.
func yamlResolve(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode; i++ {
		if i > 16 {
			return nil
		}
		n = n.Alias
	}
	return n
}

// yamlMapValue is the value of the key of a mapping, ok false when n is not a
// mapping or has no such key. The last of several equal keys counts.
func yamlMapValue(n *yaml.Node, key string) (*yaml.Node, bool) {
	n = yamlResolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, false
	}
	var out *yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k := n.Content[i]; k.Kind == yaml.ScalarNode && k.Value == key {
			out = n.Content[i+1]
		}
	}
	return out, out != nil
}
