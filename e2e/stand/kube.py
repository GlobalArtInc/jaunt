import json
import os
import shutil

from . import engine
from .layout import AGENTS_HOST, AGENTS_PORT, BINARIES, KUBE_CLUSTER, KUBE_NODE, NETWORK, OUT, PROJECT, ROOT, container
from .report import StepFailed

NEW_KUBECTL = "v1.35.10"
OLD_KUBECTL = "v1.29.15"
NAMESPACE = "jaunt"
RELEASE = "jaunt-agent"
FULLNAME = "{}-jaunt-kube-agent".format(RELEASE)
STATE_SECRET = "jaunt-agent-state"
STATE_FILES = ("state.json", "tls.key", "ssh_host_ed25519", "x509.der", "ssh_host_ed25519-cert.pub", "ca-root.der")
ENROL_NODE = "node-a"
ENROL_STATE_DIR = "/tmp/kube-state"
ENROL_TOKEN_FILE = "/tmp/kube-join-token"
KUBE_STAND_SCRIPT = os.path.join(ROOT, "scripts", "kube-stand.sh")
CHART = os.path.join(ROOT, "deploy", "helm", "jaunt-kube-agent")
WS_CLIENT = os.path.join(ROOT, "e2e", "stand", "wsexec.py")
WS_CLIENT_REMOTE = "/usr/local/lib/wsexec.py"
AGENT_CONTAINERFILE = os.path.join(ROOT, "e2e", "kube", "agent.Containerfile")
PLATFORMS = {"x86_64": "linux/amd64", "aarch64": "linux/arm64", "arm64": "linux/arm64"}
RUN_AS_AGENT = ["setpriv", "--reuid=jaunt", "--regid=jaunt", "--init-groups", "--"]


class Kube:
    def __init__(self, stand):
        self.stand = stand
        self.project = "{}-kube".format(PROJECT)
        self.name = "{}-k3s".format(self.project)
        self.dir = os.path.join(OUT, "kube", PROJECT)
        self.kubeconfig = os.path.join(self.dir, "kubeconfig")
        self.state_dir = os.path.join(OUT, "kube", PROJECT + "-state")
        self.agent_image = "localhost/{}-agent:e2e".format(PROJECT)
        self.host_kubectl = None
        self.client_binaries = {}
        self.started = False
        self.connected = False
        self.images = []

    def script(self, *args, timeout=900):
        return engine.run(
            ["bash", KUBE_STAND_SCRIPT, *args], timeout=timeout,
            env={"KUBE_STAND_PROJECT": self.project, "CONTAINER_ENGINE": engine.ENGINE},
        )

    def require_rootful(self):
        if engine.is_rootless():
            raise StepFailed(
                "k3s needs a rootful container engine and shares the e2e network; on podman set E2E_PODMAN_CONNECTION to a "
                "rootful connection, for example podman-machine-default-root")

    def up(self):
        self.require_rootful()
        shutil.rmtree(self.dir, ignore_errors=True)
        self.started = True
        shown = self.script("up", self.dir, timeout=900)
        if not shown.ok:
            raise StepFailed("the k3s stand did not start:\n" + shown.text()[-2000:])
        joined = engine.engine("network", "connect", NETWORK, self.name)
        if not joined.ok:
            raise StepFailed("joining the k3s container to the e2e network failed: " + joined.text())
        self.connected = True

    def down(self):
        problems = []
        if self.connected:
            left = engine.engine("network", "disconnect", "--force", NETWORK, self.name)
            if not left.ok and "is not connected" not in left.text() and "no such container" not in left.text().lower():
                problems.append("leaving the e2e network: " + left.text())
            self.connected = False
        if self.started or os.path.isdir(self.dir):
            gone = self.script("down", self.dir, timeout=300)
            if not gone.ok:
                problems.append("removing the k3s stand: " + gone.text())
            self.started = False
        for image in self.images:
            engine.engine("rmi", "--force", image)
        self.images = []
        shutil.rmtree(self.dir, ignore_errors=True)
        shutil.rmtree(self.state_dir, ignore_errors=True)
        if problems:
            raise StepFailed("; ".join(problems))

    def fetch_kubectl(self, version, platform=None):
        argv = ["kubectl", version] + ([platform] if platform else [])
        shown = self.script(*argv, timeout=600)
        if not shown.ok:
            raise StepFailed("kubectl {} could not be fetched: {}".format(version, shown.text()))
        return shown.out.strip().splitlines()[-1]

    def install_kubectls(self):
        self.host_kubectl = self.fetch_kubectl(NEW_KUBECTL)
        machine = self.stand.on_client(["uname", "-m"]).out.strip()
        if machine not in PLATFORMS:
            raise StepFailed("the client container runs on an unknown CPU: {}".format(machine))
        for version, name in ((NEW_KUBECTL, "kubectl"), (OLD_KUBECTL, "kubectl-1.29")):
            path = self.fetch_kubectl(version, PLATFORMS[machine])
            copied = engine.engine("cp", path, "{}:/usr/local/bin/{}".format(container("client"), name))
            if not copied.ok:
                raise StepFailed("copying {} into the client failed: {}".format(name, copied.text()))
            shown = self.stand.on_client([name, "version", "--client", "--output=json"])
            if not shown.ok:
                raise StepFailed("{} does not run in the client: {}".format(name, shown.text()))
            self.client_binaries[name] = json.loads(shown.out)["clientVersion"]["gitVersion"]
        self.install_ws_client()
        return dict(self.client_binaries)

    def install_ws_client(self):
        copied = engine.engine("cp", WS_CLIENT, "{}:{}".format(container("client"), WS_CLIENT_REMOTE))
        if not copied.ok:
            raise StepFailed("copying the WebSocket client into the client container failed: " + copied.text())

    def ws(self, user, spec, timeout=120):
        shown = engine.run(
            engine.exec_argv(container("client"), ["python3", "-I", WS_CLIENT_REMOTE], user=user, env=self.stand.user_env(user), interactive=True),
            timeout=timeout, input_text=json.dumps(spec))
        if not shown.ok:
            raise StepFailed("the WebSocket client failed: " + shown.text()[-1500:])
        return json.loads(shown.out)

    def admin(self, *args, timeout=120, input_text=None):
        if self.host_kubectl is None:
            self.host_kubectl = self.fetch_kubectl(NEW_KUBECTL)
        return engine.run(
            [self.host_kubectl, "--kubeconfig", self.kubeconfig, *args], timeout=timeout, input_text=input_text,
        )

    def admin_ok(self, *args, timeout=120, input_text=None):
        shown = self.admin(*args, timeout=timeout, input_text=input_text)
        if not shown.ok:
            raise StepFailed("kubectl {} failed: {}".format(" ".join(args[:4]), shown.text()[-1500:]))
        return shown.out

    def apply(self, manifest):
        return self.admin_ok("apply", "-f", "-", input_text=manifest)

    def pod_image(self, image):
        return image if "/" in image or engine.ENGINE != "podman" else "localhost/" + image

    def import_image(self, image):
        piped = engine.run(
            ["sh", "-c", '"$0" save "$1" | "$0" exec -i "$2" ctr images import -', engine.ENGINE, image, self.name],
            timeout=900,
        )
        if not piped.ok:
            raise StepFailed("importing {} into k3s failed: {}".format(image, piped.text()[-1500:]))

    def build_agent_image(self):
        context = os.path.join(OUT, "kube", PROJECT + "-image")
        shutil.rmtree(context, ignore_errors=True)
        os.makedirs(context)
        try:
            shutil.copy(os.path.join(BINARIES, "jaunt-agent"), os.path.join(context, "jaunt-agent"))
            built = engine.engine("build", "-t", self.agent_image, "-f", AGENT_CONTAINERFILE, context, timeout=900)
            if not built.ok:
                raise StepFailed("building the agent image failed: " + built.text()[-1500:])
        finally:
            shutil.rmtree(context, ignore_errors=True)
        self.images.append(self.agent_image)
        self.import_image(self.agent_image)

    def jauntd_address(self):
        shown = engine.engine("inspect", container("jauntd"))
        if not shown.ok:
            raise StepFailed("inspecting jauntd failed: " + shown.text())
        networks = json.loads(shown.out)[0]["NetworkSettings"]["Networks"]
        address = networks.get(NETWORK, {}).get("IPAddress")
        if not address:
            raise StepFailed("jauntd has no address on the network {}".format(NETWORK))
        return address

    def alias_agents_name(self, address):
        alias = json.dumps([{"op": "add", "path": "/spec/template/spec/hostAliases", "value": [{"ip": address, "hostnames": [AGENTS_HOST]}]}])
        self.admin_ok("-n", NAMESPACE, "patch", "deployment", FULLNAME, "--type=json", "-p", alias)
        shown = self.admin("-n", NAMESPACE, "rollout", "status", "deployment/{}".format(FULLNAME), "--timeout=120s", timeout=140)
        if not shown.ok:
            raise StepFailed("the agent deployment did not roll out with the alias for {}: {}\n{}".format(AGENTS_HOST, shown.text()[-500:], self.agent_log(tail=40)[-1500:]))
        resolved = self.admin("-n", NAMESPACE, "exec", "deployment/{}".format(FULLNAME), "--", "getent", "hosts", AGENTS_HOST)
        if not resolved.ok or address not in resolved.out:
            raise StepFailed("the agent pod does not resolve {} to {}: {}\n{}".format(AGENTS_HOST, address, resolved.text()[-300:], self.agent_log(tail=40)[-1500:]))

    def api_addresses(self):
        service = self.admin_ok("-n", "default", "get", "service", "kubernetes", "-o", "jsonpath={.spec.clusterIP}").strip()
        listed = self.admin_ok(
            "-n", "default", "get", "endpointslices", "-l", "kubernetes.io/service-name=kubernetes",
            "-o", "jsonpath={.items[*].endpoints[*].addresses[*]}").split()
        return [service] + listed

    def enrol_agent_outside_the_pod(self, labels):
        stand = self.stand
        issued = stand.jauntd(
            "join-token", "create", "--name", KUBE_NODE, "--service", "kubernetes:{}@{}".format(KUBE_CLUSTER, labels),
            "--uses", "1", "--ttl", "1h",
        )
        token = issued.out.strip()
        if not issued.ok or not token.startswith("jt1."):
            raise StepFailed("creating the join token failed: " + issued.err.strip()[-500:])
        stand.secrets.append(token)
        placed = engine.run(engine.exec_argv(container(ENROL_NODE), [
            "sh", "-c", "umask 077 && cat >{f} && chown jaunt:jaunt {f} && rm -rf {d}".format(f=ENROL_TOKEN_FILE, d=ENROL_STATE_DIR),
        ], interactive=True), input_text=token, timeout=30)
        if not placed.ok:
            raise StepFailed("placing the join token failed: " + placed.err.strip()[-300:])
        try:
            enrolled = stand.on_node(ENROL_NODE, [
                *RUN_AS_AGENT, "/usr/local/bin/jaunt-agent", "enroll", "--server", "http://127.0.0.1:7001",
                "--name", KUBE_NODE, "--ca-pin", stand.ca_pin, "--state-dir", ENROL_STATE_DIR, "--token-file", ENROL_TOKEN_FILE,
            ], timeout=120)
        finally:
            stand.on_node(ENROL_NODE, ["rm", "-f", ENROL_TOKEN_FILE])
        if not enrolled.ok or "enrolled as node" not in enrolled.err:
            raise StepFailed("the enrolment of the cluster agent failed: " + enrolled.text()[-800:])
        return token

    def collect_state(self):
        shutil.rmtree(self.state_dir, ignore_errors=True)
        os.makedirs(self.state_dir, mode=0o700)
        for name in STATE_FILES:
            copied = engine.engine("cp", "{}:{}/{}".format(container(ENROL_NODE), ENROL_STATE_DIR, name), os.path.join(self.state_dir, name))
            if not copied.ok:
                raise StepFailed("copying {} out of {} failed: {}".format(name, ENROL_NODE, copied.text()))
        self.stand.on_node(ENROL_NODE, ["rm", "-rf", ENROL_STATE_DIR])

    def seed_state_secret(self):
        sources = ["--from-file={}={}".format(name, os.path.join(self.state_dir, name)) for name in STATE_FILES]
        self.admin_ok("-n", NAMESPACE, "create", "secret", "generic", STATE_SECRET, *sources)
        self.admin_ok("-n", NAMESPACE, "label", "secret", STATE_SECRET, "app.kubernetes.io/managed-by=Helm")
        self.admin_ok(
            "-n", NAMESPACE, "annotate", "secret", STATE_SECRET,
            "meta.helm.sh/release-name={}".format(RELEASE), "meta.helm.sh/release-namespace={}".format(NAMESPACE))
        shutil.rmtree(self.state_dir, ignore_errors=True)

    def install_chart(self, ca_pin, labels, user_names, group_names, api_cidrs, jauntd_cidr):
        repository, tag = self.agent_image.rsplit(":", 1)
        values = [
            "--set", "server=https://jaunt.e2e.test",
            "--set", "caPin={}".format(ca_pin),
            "--set", "cluster.name={}".format(KUBE_CLUSTER),
            "--set", "cluster.audit=all",
            "--set", "joinToken.existingSecret=jaunt-join-token",
            "--set", "impersonation.userNames={{{}}}".format(",".join(user_names)),
            "--set", "impersonation.groupNames={{{}}}".format(",".join(group_names)),
            "--set", "image.repository={}".format(repository),
            "--set", "image.tag={}".format(tag),
            "--set", "image.pullPolicy=Never",
            "--set", "networkPolicy.egress.apiServer.cidrs={{{}}}".format(",".join(api_cidrs)),
            "--set", "networkPolicy.egress.jauntServer.cidrs={{{}}}".format(jauntd_cidr),
            "--set", "networkPolicy.egress.jauntServer.ports={{{}}}".format(AGENTS_PORT),
        ]
        for key, value in labels.items():
            values += ["--set", "cluster.labels.{}={}".format(key, value)]
        shown = engine.run(
            ["helm", "--kubeconfig", self.kubeconfig, "install", RELEASE, CHART, "--namespace", NAMESPACE, *values], timeout=180,
        )
        if not shown.ok:
            raise StepFailed("helm install failed: " + shown.text()[-1500:])

    def uninstall_chart(self):
        engine.run(["helm", "--kubeconfig", self.kubeconfig, "uninstall", RELEASE, "--namespace", NAMESPACE], timeout=120)

    def agent_log(self, tail=400, previous=False):
        argv = ["-n", NAMESPACE, "logs", "deployment/{}".format(FULLNAME), "--all-containers", "--tail={}".format(tail)]
        shown = self.admin(*(argv + (["--previous"] if previous else [])))
        return shown.out + shown.err

    def collect_diagnostics(self, log_dir):
        os.makedirs(log_dir, exist_ok=True)
        deployment = "deployment/{}".format(FULLNAME)
        dns = ["-n", "kube-system"]
        gathered = {
            "k3s.log": engine.engine("logs", self.name),
            "k3s-resolv.txt": engine.engine(
                "exec", self.name, "sh", "-c",
                "for f in /etc/resolv.conf /var/lib/rancher/k3s/agent/etc/resolv.conf; do echo \"== $f\"; cat $f 2>&1; done"),
            "e2e-network.json": engine.engine("network", "inspect", NETWORK),
        }
        requests = {
            "agent-pod.log": ["-n", NAMESPACE, "logs", deployment, "--all-containers", "--tail=-1"],
            "agent-pod-previous.log": ["-n", NAMESPACE, "logs", deployment, "--all-containers", "--previous", "--tail=-1"],
            "agent-pod.yaml": ["-n", NAMESPACE, "get", "pods", "-o", "yaml"],
            "coredns.log": dns + ["logs", "deployment/coredns", "--tail=200"],
            "coredns-previous.log": dns + ["logs", "deployment/coredns", "--previous", "--tail=200"],
            "coredns-describe.txt": dns + ["describe", "pod", "-l", "k8s-app=kube-dns"],
            "coredns-pod.yaml": dns + ["get", "pod", "-l", "k8s-app=kube-dns", "-o", "yaml"],
            "coredns-configmaps.yaml": dns + ["get", "configmap", "coredns", "coredns-custom", "--ignore-not-found", "-o", "yaml"],
            "kube-events.txt": ["get", "events", "-A", "--sort-by=.lastTimestamp"],
            "kube-pods.txt": ["get", "pods", "-A", "-o", "wide"],
        }
        try:
            for name, argv in requests.items():
                gathered[name] = self.admin(*argv)
        except StepFailed as failure:
            with open(os.path.join(log_dir, "kube-diagnostics-error.txt"), "w") as handle:
                handle.write(str(failure) + "\n")
        for name, shown in gathered.items():
            with open(os.path.join(log_dir, name), "w") as handle:
                handle.write(shown.out + shown.err)

    def agent_pod(self):
        shown = self.admin(
            "-n", NAMESPACE, "get", "pods", "-l", "app.kubernetes.io/instance={}".format(RELEASE),
            "-o", "jsonpath={.items[0].metadata.name}")
        return shown.out.strip() if shown.ok else ""
