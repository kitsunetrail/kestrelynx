package procfs

import "testing"

func TestKubernetesScope(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const uid = "90c1dfac-db7f-4c11-8606-3856101ecea8"
	const uidUnder = "90c1dfac_db7f_4c11_8606_3856101ecea8"
	const hash = "0123456789abcdef0123456789abcdef"
	cases := []struct {
		name, path string
		pod, scope string
		ok         bool
	}{
		{"systemd guaranteed", "/kubepods.slice/kubepods-pod" + uidUnder + ".slice/cri-containerd-" + id + ".scope", uid, "/kubepods.slice/kubepods-pod" + uidUnder + ".slice/cri-containerd-" + id + ".scope", true},
		{"systemd burstable", "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + uidUnder + ".slice/cri-containerd-" + id + ".scope", uid, "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + uidUnder + ".slice/cri-containerd-" + id + ".scope", true},
		{"systemd besteffort child", "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + uidUnder + ".slice/cri-containerd-" + id + ".scope/init.scope", uid, "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + uidUnder + ".slice/cri-containerd-" + id + ".scope", true},
		{"systemd static pod", "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + hash + ".slice/cri-containerd-" + id + ".scope", hash, "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + hash + ".slice/cri-containerd-" + id + ".scope", true},
		{"systemd class mismatch", "/kubepods.slice/kubepods-burstable.slice/kubepods-besteffort-pod" + uidUnder + ".slice/cri-containerd-" + id + ".scope", "", "", false},
		{"systemd class without directory", "/kubepods.slice/kubepods-burstable-pod" + uidUnder + ".slice/cri-containerd-" + id + ".scope", "", "", false},
		{"systemd pod slice alone", "/kubepods.slice/kubepods-pod" + uidUnder + ".slice", "", "", false},
		{"systemd not at the root", "/user.slice/kubepods.slice/kubepods-pod" + uidUnder + ".slice/cri-containerd-" + id + ".scope", "", "", false},
		{"systemd another runtime", "/kubepods.slice/kubepods-pod" + uidUnder + ".slice/crio-" + id + ".scope", "", "", false},
		{"cgroupfs guaranteed", "/kubepods/pod" + uid + "/" + id, uid, "/kubepods/pod" + uid + "/" + id, true},
		{"cgroupfs burstable child", "/kubepods/burstable/pod" + uid + "/" + id + "/a/b", uid, "/kubepods/burstable/pod" + uid + "/" + id, true},
		{"cgroupfs static pod", "/kubepods/besteffort/pod" + hash + "/" + id, hash, "/kubepods/besteffort/pod" + hash + "/" + id, true},
		{"cgroupfs nested look-alike", "/kubepods/burstable/pod" + uid + "/" + id + "/kubepods/pod" + uid + "/" + "f" + id[1:], uid, "/kubepods/burstable/pod" + uid + "/" + id, true},
		{"cgroupfs not at the root", "/docker/" + id + "/kubepods/pod" + uid + "/" + id, "", "", false},
		{"cgroupfs pod alone", "/kubepods/pod" + uid, "", "", false},
		{"cgroupfs short id", "/kubepods/pod" + uid + "/" + id[:63], "", "", false},
		{"docker", "/system.slice/docker-" + id + ".scope", "", "", false},
		{"root", "", "", "", false},
	}
	for _, c := range cases {
		pod, cid, scope, ok := KubernetesScope(c.path)
		if ok != c.ok || pod != c.pod || scope != c.scope || (ok && cid != id) {
			t.Errorf("%s: KubernetesScope(%q) = %q %q %q %v, want %q %q %v", c.name, c.path, pod, cid, scope, ok, c.pod, c.scope, c.ok)
		}
	}
}

func TestCgroupTail(t *testing.T) {
	cases := []struct {
		data, tail string
		ok         bool
	}{
		{"0::/\n", "", true},
		{"0::/../..\n", "", true},
		{"0::/../../kubepods-besteffort.slice/pod/x.scope\n", "/kubepods-besteffort.slice/pod/x.scope", true},
		{"0::/kubepods/pod/x\n", "/kubepods/pod/x", true},
		{"0::/..x/y\n", "/..x/y", true},
		{"0::/a/\n", "/a", true},
		{"1:name=systemd:/a\n0::/b\n", "", false},
		{"garbage", "", false},
	}
	for _, c := range cases {
		tail, ok := CgroupTail([]byte(c.data))
		if tail != c.tail || ok != c.ok {
			t.Errorf("CgroupTail(%q) = %q %v, want %q %v", c.data, tail, ok, c.tail, c.ok)
		}
	}
}

func TestTailOf(t *testing.T) {
	cases := []struct {
		full, tail string
		want       bool
	}{
		{"/kubepods/pod1/abc", "", true},
		{"/kubepods/pod1/abc", "/pod1/abc", true},
		{"/kubepods/pod1/abc", "/kubepods/pod1/abc", true},
		{"/kubepods/pod1/abc", "/abc", true},
		{"/kubepods/pod1/abc", "/bc", false},
		{"/kubepods/pod1/abc", "/pod2/abc", false},
		{"/kubepods/pod1/abc", "/x/kubepods/pod1/abc", false},
		{"", "/a", false},
	}
	for _, c := range cases {
		if got := TailOf(c.full, c.tail); got != c.want {
			t.Errorf("TailOf(%q, %q) = %v, want %v", c.full, c.tail, got, c.want)
		}
	}
}

func TestUnderScope(t *testing.T) {
	const a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const b = "f123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const scope = "/kubepods/burstable/pod1/" + a
	cases := []struct {
		data string
		want bool
	}{
		{"0::/../../pod1/" + a + "\n", true},
		{"0::/../" + a + "\n", true},
		{"0::/../../../burstable/pod1/" + a + "/child\n", true},
		{"0::" + scope + "/child/deeper\n", true},
		// A directory named like the container under another container.
		{"0::/../../pod2/" + b + "/" + a + "/child\n", false},
		{"0::/../../pod1/" + b + "/" + a + "\n", false},
		// The same ID in another Pod, or under another class.
		{"0::/../../pod2/" + a + "\n", false},
		{"0::/../../../besteffort/pod1/" + a + "\n", false},
		{"0::/../../pod1/" + a + "x\n", false},
		{"0::/../../pod1/x" + a + "\n", false},
		{"0::/../../pod1\n", false},
		{"0::/\n", false},
		{"0::/../..\n", false},
		{"0::/child\n", false},
		{"1:cpu:" + scope + "\n", false},
	}
	for _, c := range cases {
		if got := UnderScope([]byte(c.data), scope); got != c.want {
			t.Errorf("UnderScope(%q) = %v, want %v", c.data, got, c.want)
		}
	}
	if UnderScope([]byte("0::/a/b\n"), "") {
		t.Errorf("an empty scope passed")
	}
}
