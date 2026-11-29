from . import (
    db, enrol, expiry, forwarding, host_users, host_users_systemd, kube, logins, nodes, policy, recording, recording_faults, revocation, rotation_audit,
    rotation_force, rotation_host, rotation_setup, rotation_user, ssh, tcp_service, transfers,
)

SCENARIOS = [
    ("enrol", enrol.run),
    ("logins", logins.run),
    ("ssh", ssh.run),
    ("transfers", transfers.run),
    ("forwarding", forwarding.run),
    ("policy", policy.run),
    ("tcp_service", tcp_service.run),
    ("host_users", host_users.run),
    ("recording", recording.run),
    ("recording_faults", recording_faults.run),
    ("revocation", revocation.run),
    ("nodes", nodes.run),
    ("expiry", expiry.run),
]

PREREQUISITES = {
    "tcp_service": ["enrol", "logins"],
}

DB_SCENARIOS = [
    ("enrol", enrol.run),
    ("logins", logins.run),
    ("db", db.run),
]

KUBE_SCENARIOS = [
    ("enrol", enrol.run),
    ("logins", logins.run),
    ("kube", kube.run),
]

ROTATION_SCENARIOS = [
    ("rotation_setup", rotation_setup.run),
    ("rotation_user", rotation_user.run),
    ("rotation_host", rotation_host.run),
    ("rotation_force", rotation_force.run),
    ("rotation_audit", rotation_audit.run),
]

SYSTEMD_SCENARIOS = [
    ("host_users_systemd", host_users_systemd.run),
]
