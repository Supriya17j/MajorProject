# CloudDR

CloudDR is a college project that backs up branch files and helps you choose a safe recovery point. One person stages the selected backup. A different person checks and approves the plan before restoration.

## Run it on your machine

From this folder, use Python 3.12 on Linux or macOS. The local demo uses synthetic files and local storage. It needs no AWS account.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements-lock.txt

export CLOUDDR_DATA_DIR="$(mktemp -d)/runtime"
export CLOUDDR_MODE=demo CLOUDDR_STORE=local
export CLOUDDR_REQUIRE_HTTPS=0 CLOUDDR_SECURE_COOKIE=0
export CLOUDDR_PRACTICE_ENABLED=1
export CLOUDDR_PRACTICE_USERS=studentoperator,studentapprover

.venv/bin/python -m clouddr init
.venv/bin/python -m clouddr seed-demo
.venv/bin/python -m clouddr add-user studentoperator operator
.venv/bin/python -m clouddr add-user studentapprover approver
.venv/bin/waitress-serve --listen=127.0.0.1:5000 --call clouddr.web:create_app
```

Choose a different password of at least 14 characters for each account. Open [the local app](http://127.0.0.1:5000/login) in two browser profiles and select Practice Files. Keep these HTTP settings on loopback. Use verified HTTPS and Secure cookies when hosting.

## Find the tests and guides

- `clouddr/` contains the Flask app, detector, backup logic and recovery policy.
- `tests/` contains the regression suite. Run `.venv/bin/python -m unittest discover -s tests -v`.
- `deployment/` contains Terraform, IAM policies and the host setup files.
- The delivery ZIP has a separate `Documents/` folder. Start with **CloudDR Practical Guide for Supriya** to use the app. **Setup and AWS Guide** covers installation and hosting. The separately supplied **Phase 2 report** covers the measurements, requirements and known limits.

Dashboard Overview charts use saved telemetry and catalog records. The practical guide explains each chart and how to collect a new reading.

Keep credentials, local runtime files and Terraform state out of the repository. Keep the report's acknowledgments and follow your institution’s rules for disclosing contributions and assistance.
