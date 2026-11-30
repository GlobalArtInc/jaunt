from stand import webdrive
from stand.layout import KUBE_CLUSTER

from . import kube_kit as kit, kube_web_kit as wk

BOGUS_TICKET = "A" * 43
ROUTES = ("clusters", "namespaces", "pods", "ticket", "terminal")
JAR = "/tmp/k8e-web-switch"


def probe(browser):
    cluster = {"cluster": KUBE_CLUSTER}
    answers = {
        "clusters": browser.get("/v1/web/kube/clusters"),
        "namespaces": browser.post("/v1/web/kube/namespaces", cluster),
        "pods": browser.post("/v1/web/kube/pods", dict(cluster, namespace=kit.NAMESPACE)),
        "ticket": browser.ticket(wk.target()),
        "terminal": browser.open("probe", wk.target(), BOGUS_TICKET),
    }
    return {name: answer["status"] for name, answer in answers.items()}, answers


def fresh(stand):
    return webdrive.Browser("switch", stand.web_login("dave", JAR))


def run(stand, report, kube, state):
    with report.step("web_terminal.kube false: every /v1/web/kube route answers 404 to a signed-in user, and the same requests worked before and work again after") as step:
        browser = fresh(stand)
        try:
            on, answers = probe(browser)
            step.expect(on == {"clusters": 200, "namespaces": 200, "pods": 200, "ticket": 200, "terminal": 403}, "with the feature on: {}".format(on))
            step.expect(len(answers["clusters"]["body"]) == 1, str(answers["clusters"]["body"]))
            browser.stop()
            stand.web_kube = False
            stand.restart_jauntd()
            browser = fresh(stand)
            off, answers = probe(browser)
            step.expect(off == {name: 404 for name in ROUTES}, "with the feature off: {}".format(off))
            step.expect(all(answer["body"] == {"error": "not_found"} for answer in answers.values()), "the 404 bodies: {}".format({name: answer["text"] for name, answer in answers.items()}))
            session = browser.get("/v1/web/session")
            step.expect(session["status"] == 200 and session["body"]["user_id"] == browser.session["user_id"], "the web session is not alive with the feature off: {}".format(str(session)[:200]))
        finally:
            browser.stop()
            if stand.web_kube is not None:
                stand.web_kube = None
                stand.restart_jauntd()
        browser = fresh(stand)
        try:
            again, _ = probe(browser)
            step.expect(again["clusters"] == 200 and again["ticket"] == 200 and again["terminal"] == 403, "after the feature is switched on again: {}".format(again))
            step.expect(again["namespaces"] in (200, 503) and again["pods"] in (200, 503), "after the feature is switched on again: {}".format(again))
            step.note("after the second restart {}".format(", ".join("{} {}".format(name, status) for name, status in again.items())))
        finally:
            browser.stop()
