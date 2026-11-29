import json
import os
import re
import secrets
import shutil

from . import engine
from .layout import CONTAINER_DIR, NETWORK, PG_HOST, PG_PORT, RUN_DIR, container
from .report import StepFailed
from .stand import write_file

IMAGE = "docker.io/library/postgres:17@sha256:b60e90042aa6b8dbecd58e224b3e36114dbf8ad754465264c2476ad58a86e45c"
ROLE = "pg"
SOCKET_DIR = "/var/run/postgresql"
CA_FILE = "e2e-test-only-ca.pem"
READY_SECS = 120
PULL_SECS = 900

INIT_SQL = """create role app login password 'e2e-not-used-by-jaunt';
create role readonly login password 'e2e-not-used-by-jaunt';
create role pwuser login password 'e2e-asked-by-the-database';
create database shop owner app;
create database scratch owner app;
\\connect shop
create table items (id int primary key, label text not null);
insert into items values (1, 'alpha'), (2, 'beta'), (3, '{row}');
alter table items owner to app;
grant select on items to readonly;
"""

HBA = """local all all trust
hostssl all pwuser {agent}/32 scram-sha-256
hostssl all all {agent}/32 cert clientcert=verify-full
host all all all reject
"""


def address_of(role):
    shown = engine.engine("inspect", container(role))
    if not shown.ok:
        raise StepFailed("inspecting {} failed: {}".format(role, shown.text()))
    networks = json.loads(shown.out)[0]["NetworkSettings"]["Networks"]
    address = networks.get(NETWORK, {}).get("IPAddress")
    if not address:
        raise StepFailed("{} has no address on the network {}".format(role, NETWORK))
    return address


class Postgres:
    def __init__(self, stand):
        self.stand = stand
        self.dir = os.path.join(RUN_DIR, "pg")
        self.certs = os.path.join(self.dir, "certs")
        self.conf = os.path.join(self.dir, "conf")
        self.name = container(ROLE)
        self.started = False
        self.ca_pem = ""
        self.agent_address = ""
        self.row_marker = "row-" + secrets.token_hex(8)
        self.superuser_password = secrets.token_hex(16)
        stand.secrets.append(self.superuser_password)

    def pull(self):
        if engine.engine("image", "inspect", IMAGE).ok:
            return
        pulled = engine.engine("pull", "--quiet", IMAGE, timeout=PULL_SECS)
        if not pulled.ok:
            raise StepFailed("pulling {} failed: {}".format(IMAGE, pulled.text()[-1000:]))

    def make_certificates(self):
        made = engine.engine(
            "run", "--rm", "--security-opt", "label=disable", "-v", "{}:/certs".format(self.certs),
            "-v", "{}:/e2e:ro".format(CONTAINER_DIR), self.stand.tool_image, "sh", "/e2e/mkcerts.sh", "pg",
        )
        if not made.ok:
            raise StepFailed("creating the database certificate failed: " + made.text()[-1000:])
        with open(os.path.join(self.certs, CA_FILE)) as handle:
            self.ca_pem = handle.read()

    def up(self, db_client_pem, agent_address):
        self.agent_address = agent_address
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.certs)
        os.makedirs(self.conf)
        os.makedirs(os.path.join(self.conf, "init"))
        self.pull()
        self.make_certificates()
        write_file(os.path.join(self.conf, "db-client.pem"), db_client_pem)
        write_file(os.path.join(self.conf, "pg_hba.conf"), HBA.format(agent=agent_address))
        write_file(os.path.join(self.conf, "init", "10-e2e.sql"), INIT_SQL.format(row=self.row_marker))
        self.started = True
        self.stand.create(ROLE, IMAGE, [PG_HOST], [
            (self.conf, "/pg/conf:ro"), (self.certs, "/pg/certs:ro"), (CONTAINER_DIR, "/e2e:ro"),
            (os.path.join(self.conf, "init"), "/docker-entrypoint-initdb.d:ro"),
        ], ["/e2e/pg.sh"], env={"POSTGRES_PASSWORD": self.superuser_password}, tmpfs=["/var/lib/postgresql/data"])
        self.stand.wait_until("the database accepts connections", self.ready, READY_SECS, interval=1)

    def ready(self):
        return engine.exec_in(self.name, ["pg_isready", "-h", "127.0.0.1", "-p", str(PG_PORT)], timeout=30).ok

    def sql(self, statement, database="postgres", timeout=60):
        return engine.exec_in(self.name, [
            "psql", "-X", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-h", SOCKET_DIR, "-U", "postgres", "-d", database, "-c", statement,
        ], timeout=timeout)

    def scalar(self, statement, database="postgres"):
        shown = self.sql(statement, database)
        if not shown.ok:
            raise StepFailed("the database query failed: " + shown.text())
        return shown.out.strip()

    def agent_lines(self, event):
        needle = "connection {}:".format(event)
        address = re.compile(r"(?<![0-9.]){}(?![0-9.])".format(re.escape(self.agent_address)))
        return [line for line in self.log().splitlines() if needle in line and address.search(line)]

    def log(self):
        shown = engine.engine("logs", self.name)
        return shown.out + shown.err

    def collect(self, log_dir):
        os.makedirs(log_dir, exist_ok=True)
        write_file(os.path.join(log_dir, "postgres.log"), self.log())

    def down(self):
        if not self.started:
            return
        engine.engine("kill", self.name)
        removed = engine.engine("rm", "-f", "--volumes", self.name)
        shutil.rmtree(self.dir, ignore_errors=True)
        self.started = False
        if not removed.ok and "no such container" not in removed.text().lower():
            raise StepFailed("removing the database container failed: " + removed.text())
