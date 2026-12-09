package runner

import (
	"reflect"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

func TestKubeStartSettings(t *testing.T) {
	image := scanner.ImageScan{
		ConfigEntrypoint: []string{"/docker-entrypoint.sh"}, ConfigCmd: []string{"nginx", "-g", "daemon off;"},
		ConfigWorkingDir: "/app", ConfigEnv: []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "MODE=image"},
	}
	unknown := docker.StartSettings{Oversize: true}
	cases := []struct {
		name string
		scan func(*scanner.ImageScan)
		ks   inventory.KubeStart
		want docker.StartSettings
	}{
		{"nothing set by the Pod", nil, inventory.KubeStart{}, docker.StartSettings{
			Entrypoint: []string{"/docker-entrypoint.sh"}, Cmd: []string{"nginx", "-g", "daemon off;"}, WorkingDir: "/app",
			Env: []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "MODE=image"}}},
		{"arguments alone replace the image's", nil, inventory.KubeStart{Args: []string{"-v"}}, docker.StartSettings{
			Entrypoint: []string{"/docker-entrypoint.sh"}, Cmd: []string{"-v"}, WorkingDir: "/app",
			Env: []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "MODE=image"}}},
		{"a command leaves no arguments of the image", nil, inventory.KubeStart{Command: []string{"/bin/app"}}, docker.StartSettings{
			Entrypoint: []string{"/bin/app"}, WorkingDir: "/app",
			Env: []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "MODE=image"}}},
		{"a command with arguments", nil, inventory.KubeStart{Command: []string{"/bin/app"}, Args: []string{"serve"}, WorkingDir: "/srv"}, docker.StartSettings{
			Entrypoint: []string{"/bin/app"}, Cmd: []string{"serve"}, WorkingDir: "/srv",
			Env: []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "MODE=image"}}},
		{"the Pod's variables go over the image's", nil, inventory.KubeStart{Env: []inventory.KubeEnv{{Name: "MODE", Value: "pod"}, {Name: "NEW", Value: "1"}}}, docker.StartSettings{
			Entrypoint: []string{"/docker-entrypoint.sh"}, Cmd: []string{"nginx", "-g", "daemon off;"}, WorkingDir: "/app",
			Env: []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "MODE=pod", "NEW=1"}}},
		{"a variable from elsewhere is not set", nil, inventory.KubeStart{Env: []inventory.KubeEnv{{Name: "MODE", Indirect: true}, {Name: "SECRET", Indirect: true}}}, docker.StartSettings{
			Entrypoint: []string{"/docker-entrypoint.sh"}, Cmd: []string{"nginx", "-g", "daemon off;"}, WorkingDir: "/app",
			Env: []string{"PATH=/usr/sbin:/usr/bin", "LANG=C"}, EnvUnknown: []string{"MODE", "SECRET"}}},
		{"a variable that refers to another is not set", nil, inventory.KubeStart{Env: []inventory.KubeEnv{{Name: "PATH", Value: "$(EXTRA):/bin"}}}, docker.StartSettings{
			Entrypoint: []string{"/docker-entrypoint.sh"}, Cmd: []string{"nginx", "-g", "daemon off;"}, WorkingDir: "/app",
			Env: []string{"LANG=C", "MODE=image"}, EnvUnknown: []string{"PATH"}}},
		{"a variable set twice keeps the last value", nil, inventory.KubeStart{Env: []inventory.KubeEnv{{Name: "A", Value: "1"}, {Name: "A", Value: "2"}}}, docker.StartSettings{
			Entrypoint: []string{"/docker-entrypoint.sh"}, Cmd: []string{"nginx", "-g", "daemon off;"}, WorkingDir: "/app",
			Env: []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "MODE=image", "A=2"}}},
		{"a variable set and then taken from elsewhere is not set", nil, inventory.KubeStart{Env: []inventory.KubeEnv{{Name: "A", Value: "1"}, {Name: "A", Indirect: true}}}, docker.StartSettings{
			Entrypoint: []string{"/docker-entrypoint.sh"}, Cmd: []string{"nginx", "-g", "daemon off;"}, WorkingDir: "/app",
			Env: []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "MODE=image"}, EnvUnknown: []string{"A"}}},
		{"a variable taken from elsewhere and then set is known", nil, inventory.KubeStart{Env: []inventory.KubeEnv{{Name: "A", Indirect: true}, {Name: "A", Value: "3"}}}, docker.StartSettings{
			Entrypoint: []string{"/docker-entrypoint.sh"}, Cmd: []string{"nginx", "-g", "daemon off;"}, WorkingDir: "/app",
			Env: []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "MODE=image", "A=3"}}},
		{"with variables from a whole source only the Pod's own are kept", nil, inventory.KubeStart{EnvFrom: true, Env: []inventory.KubeEnv{{Name: "NEW", Value: "1"}}}, docker.StartSettings{
			Entrypoint: []string{"/docker-entrypoint.sh"}, Cmd: []string{"nginx", "-g", "daemon off;"}, WorkingDir: "/app",
			Env: []string{"NEW=1"}, EnvOpen: true}},
		{"the commands the kubelet runs are carried", nil, inventory.KubeStart{Execs: [][]string{{"/bin/check"}, {"sh", "-c", "stop"}}}, docker.StartSettings{
			Entrypoint: []string{"/docker-entrypoint.sh"}, Cmd: []string{"nginx", "-g", "daemon off;"}, WorkingDir: "/app",
			Env: []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "MODE=image"}, Execs: [][]string{{"/bin/check"}, {"sh", "-c", "stop"}}}},
		{"a command that refers to a variable", nil, inventory.KubeStart{Command: []string{"/bin/app", "$(MODE)"}}, unknown},
		{"an argument that refers to a variable", nil, inventory.KubeStart{Args: []string{"--mode=$(MODE)"}}, unknown},
		{"the command of a probe that refers to a variable", nil, inventory.KubeStart{Execs: [][]string{{"/bin/check"}, {"sh", "$(CHECK_SCRIPT)"}}}, unknown},
		{"settings of the Pod that were not read", nil, inventory.KubeStart{Oversize: true}, unknown},
		{"settings of the image that were not read", func(s *scanner.ImageScan) { s.ConfigStartOversize = true }, inventory.KubeStart{}, unknown},
		{"an environment of the image that was cut short", func(s *scanner.ImageScan) { s.ConfigEnvTruncated = true }, inventory.KubeStart{}, unknown},
	}
	for _, tc := range cases {
		scan := image
		if tc.scan != nil {
			tc.scan(&scan)
		}
		if got := kubeStartSettings(scan, tc.ks); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got  %+v\n want %+v", tc.name, got, tc.want)
		}
	}
}
