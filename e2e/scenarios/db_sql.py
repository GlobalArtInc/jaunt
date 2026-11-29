from stand import db

from . import db_kit as kit

IDENTITY = (
    "select current_user || '|' || current_database() || '|' || (select ssl::text from pg_stat_ssl where pid = pg_backend_pid())"
    " || '|' || (select client_dn from pg_stat_ssl where pid = pg_backend_pid()) || '|' || host(inet_client_addr())"
)
TRANSACTION = """begin;
insert into items values (11, 'tx-a');
insert into items values (12, 'tx-b');
savepoint inner_point;
insert into items values (13, 'tx-c');
rollback to inner_point;
commit;
begin;
insert into items values (14, 'tx-gone');
rollback;
select string_agg(id::text, ',' order by id) from items where id between 10 and 14;
"""
EXTENDED = "select $1::int + $2::int as total \\bind 40 2 \\g\nselect $1::text || '-' || $2::text as joined \\bind left right \\g\n"
COPY_IN = "copy items (id, label) from stdin;\n20\tcopied-in\n\\.\nselect label from items where id = 20;\n"
COPY_OUT = "copy (select id, label from items where id < 4 order by id) to stdout"
LOOPBACK_ONLY = "any other address or a host name would let other machines connect as you"


def through_socket(stand, report, database, state):
    proxy = state["proxies"][kit.FULL]
    conn = proxy.conninfo("app", "shop", app=db.tag("e2e-sql"))
    with report.step("psql through the default socket runs a select, an insert, transactions, prepared statements and COPY with correct results") as step:
        shown = db.psql(stand, "alice", conn, "-c", "select label from items where id < 3 order by id")
        step.expect(shown.ok and shown.out.split() == ["alpha", "beta"], shown.text())
        shown = db.psql(stand, "alice", conn, "-c", "insert into items values (10, 'ins-a') returning id")
        step.expect(shown.ok and shown.out.strip() == "10", shown.text())
        db.write_client_file(stand, "alice", "/tmp/db-tx.sql", TRANSACTION)
        shown = db.psql(stand, "alice", conn, "-f", "/tmp/db-tx.sql")
        step.expect(shown.ok and shown.out.strip() == "10,11,12", "transactions: {}".format(shown.text()))
        db.write_client_file(stand, "alice", "/tmp/db-extended.sql", EXTENDED)
        shown = db.psql(stand, "alice", conn, "-f", "/tmp/db-extended.sql")
        step.expect(shown.ok and shown.out.split() == ["42", "left-right"], "extended protocol: {}".format(shown.text()))
        shown = db.psql(stand, "alice", conn, "-c", COPY_OUT)
        step.expect(shown.ok and shown.out == "1\talpha\n2\tbeta\n3\t{}\n".format(state["row_marker"]), "COPY TO STDOUT: {!r}".format(shown.out))
        db.write_client_file(stand, "alice", "/tmp/db-copy-in.sql", COPY_IN)
        shown = db.psql(stand, "alice", conn, "-f", "/tmp/db-copy-in.sql")
        step.expect(shown.ok and shown.out.strip() == "copied-in", "COPY FROM STDIN: {}".format(shown.text()))
        stored = database.scalar("select string_agg(id::text, ',' order by id) from items where id >= 10", "shop")
        step.expect(stored == "10,11,12,20", "the table holds {}".format(stored))

    with report.step("the database sees the agent: TLS, the client certificate of the role and the address of node-a") as step:
        shown = db.psql(stand, "alice", conn, "-c", IDENTITY)
        step.expect(shown.ok, shown.text())
        role, name, tls, subject, address = shown.out.strip().split("|")
        step.expect((role, name, tls) == ("app", "shop", "true"), shown.out)
        step.expect("CN=app" in subject, "client certificate subject {}".format(subject))
        step.expect(address == database.agent_address, "the database sees {} instead of the agent {}".format(address, database.agent_address))

    with report.step("an error of the database reaches psql unchanged") as step:
        readonly = proxy.conninfo("readonly", "shop")
        allowed = db.psql(stand, "alice", readonly, "-c", "select count(*) from items")
        step.expect(allowed.ok and allowed.out.strip().isdigit(), allowed.text())
        refused = db.psql(stand, "alice", readonly, "-c", "insert into items values (99, 'no')")
        step.expect(not refused.ok and "permission denied for table items" in refused.err, refused.text())


def through_tcp(stand, report, state):
    with report.step("psql through jaunt db proxy --tcp works on loopback; a non-loopback address and a host name are refused") as step:
        proxy = db.start_proxy(stand, "alice", kit.FULL, tcp=True)
        state["proxies"]["tcp"] = proxy
        step.expect("warning" in proxy.output(), "the proxy printed no warning: {}".format(proxy.output()))
        shown = db.psql(stand, "alice", proxy.conninfo("app", "shop"), "-c", IDENTITY)
        step.expect(shown.ok and shown.out.startswith("app|shop|true|"), shown.text())
        for address in ("0.0.0.0:5433", "192.0.2.1:5433", "localhost:5433"):
            refused = stand.on_client(["timeout", "20", "jaunt", "db", "proxy", kit.FULL, "--tcp", address], user="alice", timeout=40)
            step.expect(refused.status not in (0, 124), "--tcp {}: exit {}: {}".format(address, refused.status, refused.text()))
            step.expect(LOOPBACK_ONLY in refused.err, "--tcp {} was not refused for its address: {}".format(address, refused.text()))
