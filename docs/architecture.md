# Architecture

![Architecture](architecture.svg)

Contain -> Audit -> Remediate for a leaked IAM access key

Every step appends a JSON evidence record; the user and its history are never deleted.
