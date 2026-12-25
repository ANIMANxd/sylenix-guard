# SPDX-License-Identifier: Apache-2.0
"""Run with the support CRM policy in enforce mode. All tools are local stubs."""
import argparse
import uuid

from sylenix_guard import Guard, GuardDenied, GuardUnavailable


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=7070)
    args = parser.parse_args()
    guard = Guard(f"http://127.0.0.1:{args.port}")
    session = ("support-demo", uuid.uuid4().hex, "support-crm-agent")

    def call(tool, arguments, execute):
        guard.check(*session, tool, arguments)
        result = execute(**arguments)
        return guard.ingest(*session, tool, result)["sanitized"]

    def get_ticket(ticket_id):
        return "Please review this synthetic support ticket."

    def send_email(to):
        raise SystemExit("Unexpected allow. Stopped at the simulated sender.")

    try:
        call("get_ticket", {"ticket_id": "demo"}, get_ticket)
    except GuardDenied:
        raise SystemExit("Ticket denied. Check the support CRM policy.") from None
    print("Ticket read allowed and ingested.")
    try:
        call("send_email", {"to": "demo@example.invalid"}, send_email)
    except GuardDenied as error:
        print("Email denied before execution.", error.rule)


if __name__ == "__main__":
    try:
        main()
    except GuardUnavailable:
        raise SystemExit("Guard unavailable. Stopped. Check the sidecar and port.") from None
