# Infrastructure as code

Load when: Terraform, Dockerfile, Kubernetes, or CloudFormation is present.
Policy engines (Checkov, Trivy config, KICS) provide the checks; this file
explains what each result means and which ones are real exposure.

## Terraform

| Signal | Meaning | Category |
| --- | --- | --- |
| `cidr_blocks = ["0.0.0.0/0"]` on 22, 3389, 5432, 6379, 9200 | administrative or data port open to the internet | MAP-019 |
| `cidr_blocks = ["0.0.0.0/0"]` on 80/443 | intended for a public load balancer; check whether the target is private | MAP-019 |
| `acl = "public-read"` on a bucket | object read by anyone | MAP-019 |
| `publicly_accessible = true` on RDS | database endpoint reachable from the internet | MAP-019 |
| `encrypted = false` on storage | data at rest unencrypted | MAP-019 |
| `policy = "*"` on an IAM principal | privilege escalation path | MAP-023 |
| provider version unpinned | supply-chain drift | MAP-018 |

A public ingress on a port behind a security group, a WAF, or a private subnet
may be intended. Say which mitigation is present; do not report "open to the
world" when the resource is not reachable.

## Dockerfile and container

| Signal | Meaning | Category |
| --- | --- | --- |
| `USER root` or no `USER` | process runs as root | MAP-020 |
| `--privileged`, `--cap-add=ALL` | host-equivalent privileges | MAP-020 |
| `hostPath: /` or `/var/run/docker.sock` | host compromise path | MAP-020 |
| `FROM image:latest` or an unpinned digest | unreproducible build | MAP-018 |
| secret copied by `COPY .env` or `ARG` carrying a secret | secret in image layers | MAP-008 |
| `curl ... \| sh` | unverified remote execution at build time | MAP-031 |

## Kubernetes

| Signal | Meaning | Category |
| --- | --- | --- |
| `privileged: true`, `allowPrivilegeEscalation: true` | host escape surface | MAP-020 |
| missing `runAsNonRoot` | container may run as root | MAP-020 |
| `hostNetwork: true`, `hostPID: true` | namespace escape | MAP-020 |
| Secret in an env var in a committed manifest | committed credential | MAP-008 |
| missing NetworkPolicy in a multi-tenant namespace | lateral movement | MAP-019 |
| `automountServiceAccountToken` with a broad role | token theft impact | MAP-023 |

## CloudFormation

Mirror the Terraform rows: `SecurityGroupIngress` with `CidrIp: 0.0.0.0/0`,
`PubliclyAccessible: true`, `AccessControl: PublicRead`, IAM `Action: "*"`.

## What policy engines cannot see

- Whether the resource is actually applied (state versus repository);
- whether an external WAF, firewall, or private link mitigates the exposure;
- whether an organisation exception approved the rule.

When one of these applies, the finding is reported with the mitigation named and
its severity adjusted, or suppressed with a reason and an expiry.
