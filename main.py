import asyncio
import hmac
import json
import logging
import os
import re
import secrets
import shutil

import boto3
from botocore.exceptions import ClientError
from fastapi import Cookie, Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI()
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["127.0.0.1", "localhost"],
)

INSTANCE_PROFILE_NAME = os.getenv("EC2_INSTANCE_PROFILE", "")
INSTANCE_TYPE = os.getenv("EC2_INSTANCE_TYPE", "t3.micro")
ALLOWED_INSTANCE_TYPES = {"t2.micro", "t3.micro"}
EC2_ROLE_NAME = "FastApiEc2SsmRole"
MANAGED_BY_TAG_KEY = "ManagedBy"
MANAGED_BY_TAG_VALUE = "fastapi-ec2-ssm-console"
LEGACY_TERMINATION_INSTANCE_ID = os.getenv("LEGACY_TERMINATION_INSTANCE_ID", "").strip()
LEGACY_TERMINATION_REGION = os.getenv("LEGACY_TERMINATION_REGION", "us-east-1").strip()
LEGACY_TERMINATION_ALLOWLIST = (
    {(LEGACY_TERMINATION_REGION, LEGACY_TERMINATION_INSTANCE_ID)}
    if re.fullmatch(r"i-[0-9a-f]{8,17}", LEGACY_TERMINATION_INSTANCE_ID)
    and re.fullmatch(r"[a-z0-9-]+", LEGACY_TERMINATION_REGION)
    else set()
)
API_KEY = os.getenv("FASTAPI_API_KEY", "")
UI_SESSION_COOKIE = "ec2_ssm_session"
UI_SESSION_TOKEN = secrets.token_urlsafe(32)
SESSION_MAX_DURATION_SECONDS = 3 * 60 * 60
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def verify_api_key(
    api_key: str | None = Depends(api_key_header),
    ui_session: str | None = Cookie(default=None, alias=UI_SESSION_COOKIE),
) -> None:
    if ui_session and hmac.compare_digest(ui_session, UI_SESSION_TOKEN):
        return
    if API_KEY and api_key and hmac.compare_digest(api_key, API_KEY):
        return
    raise HTTPException(
        status_code=401,
        detail="Open the local console to authenticate this browser, or provide a valid X-API-Key header.",
    )


class LaunchRequest(BaseModel):
    region: str = Field(default="us-east-1", min_length=1, max_length=30)
    name: str = Field(default="fastapi-ec2", min_length=1, max_length=64)


class CommandRequest(BaseModel):
    region: str = Field(default="us-east-1", min_length=1, max_length=30)
    commands: list[str] = Field(min_length=1, max_length=10)


class PermissionGrantRequest(BaseModel):
    bucket: str = Field(min_length=3, max_length=63)
    confirm: bool = False


class BucketCreateRequest(BaseModel):
    bucket: str = Field(min_length=3, max_length=63)
    region: str = Field(default="us-east-1", min_length=1, max_length=30)
    confirm: bool = False


class BucketDeleteRequest(BaseModel):
    bucket: str = Field(min_length=3, max_length=63)
    region: str = Field(default="us-east-1", min_length=1, max_length=30)
    confirm_bucket: str = Field(min_length=1, max_length=63)


class TerminateRequest(BaseModel):
    region: str = Field(default="us-east-1", min_length=1, max_length=30)
    confirm: bool = False


def is_valid_s3_bucket_name(bucket: str) -> bool:
    return (
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?", bucket) is not None
        and not bucket.startswith(("xn--", "sthree-", "amzn-s3-demo-"))
        and not bucket.endswith(("-s3alias", "--ol-s3", "--x-s3", "--table-s3"))
    )


def delete_s3_object_batch(s3, bucket: str, objects: list[dict[str, str]]) -> int:
    response = s3.delete_objects(
        Bucket=bucket,
        Delete={"Objects": objects, "Quiet": True},
    )
    errors = response.get("Errors", [])
    if errors:
        raise HTTPException(
            status_code=502,
            detail=(
                f"AWS failed to delete {len(errors)} object version(s). "
                "The bucket was not deleted; some contents may already have been removed. "
                "Check bucket permissions, Object Lock, or MFA Delete."
            ),
        )
    return len(objects)


@app.get("/", response_class=HTMLResponse)
def home():
    response = HTMLResponse("""
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>EC2 SSM Console</title>
  <style>
    body { font: 16px system-ui, sans-serif; margin: 2rem auto; max-width: 900px; padding: 0 1rem; }
    label { display: block; margin: 1rem 0 .35rem; }
    input, textarea, button { font: inherit; padding: .5rem; }
    input, textarea { box-sizing: border-box; width: 100%; }
    button { cursor: pointer; margin: .3rem 0; }
    table { border-collapse: collapse; margin-top: 1rem; width: 100%; }
    th, td { border: 1px solid #aaa; padding: .5rem; text-align: left; }
    pre { background: #f2f2f2; min-height: 3rem; overflow-wrap: anywhere; padding: 1rem; white-space: pre-wrap; }
    #message { min-height: 1.5rem; }
    #terminal { border: 1px solid #aaa; height: 420px; margin-top: 1rem; }
  </style>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css">
  <script src="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.js"></script>
</head>
<body>
  <h1>EC2 SSM Console</h1>
  <p>This local page authenticates automatically. Select a running Linux instance to use the batch command panel or open an interactive Systems Manager terminal.</p>
  <label for="region">AWS region</label>
  <input id="region" value="us-east-1">
  <button id="loadInstances">Load instances</button>
  <p id="message" role="status"></p>
  <table>
    <thead><tr><th>Name</th><th>Instance ID</th><th>State</th><th>Type</th><th>Private IP</th><th>Public IP</th><th></th></tr></thead>
    <tbody id="instances"></tbody>
  </table>
  <p>Terminate is available for API-tagged instances and the explicitly approved legacy instance. Other untagged instances are left untouched.</p>
  <label for="instanceId">Selected instance ID</label>
  <input id="instanceId" readonly>
  <label for="commands">Linux commands (one per line)</label>
  <textarea id="commands" rows="4">whoami
uname -a</textarea>
  <button id="runCommands">Run commands</button>
  <pre id="output" aria-live="polite"></pre>
  <h2>Interactive terminal</h2>
  <button id="connectTerminal">Connect</button>
  <button id="disconnectTerminal" disabled>Disconnect</button>
  <button id="copyTerminalSelection">Copy selection</button>
  <button id="pasteClipboard">Paste clipboard</button>
  <p>Keyboard shortcuts: Ctrl+Shift+C to copy selected text and Ctrl+Shift+V to paste.</p>
  <div id="terminal"></div>
  <h2>Kops state bucket</h2>
  <p>S3 bucket names are globally unique. Enter a lowercase name with a unique suffix.</p>
  <label for="bucketName">S3 bucket name</label>
  <input id="bucketName" placeholder="kops-state-accountid-unique-suffix">
  <p>Create the bucket using the local AWS profile configured for FastAPI.</p>
  <button id="createStateBucket">Create bucket</button>
  <p id="bucketMessage" role="status" aria-live="polite"></p>
  <h3>Delete S3 bucket</h3>
  <p>This permanently deletes every object and version, then deletes the bucket. Only buckets created and tagged by this API can be deleted here.</p>
  <button id="deleteStateBucket">Delete bucket and all data</button>
  <p id="bucketDeleteMessage" role="status" aria-live="polite"></p>
  <h3>EC2 role permission</h3>
  <p>FastApiEc2SsmRole is separate from the local profile. This grants only s3:CreateBucket for the entered bucket and requires iam:PutRolePolicy on the local profile.</p>
  <button id="grantBucketPermission">Grant permission</button>
  <script>
    const byId = (id) => document.getElementById(id);
    let terminal;
    let terminalSocket;
    const maxTerminalInputLength = 262144;
    const sendTerminalInput = (data) => {
      if (!terminalSocket || terminalSocket.readyState !== WebSocket.OPEN) return;
      if (data.length > maxTerminalInputLength) {
        byId("message").textContent = "Paste is too large (maximum 256 KB).";
        return;
      }
      const characters = Array.from(data);
      for (let offset = 0; offset < characters.length; offset += 2048) {
        terminalSocket.send(JSON.stringify({
          type: "input",
          data: characters.slice(offset, offset + 2048).join("")
        }));
      }
    };
    const api = async (path, options = {}) => {
      const headers = new Headers(options.headers || {});
      if (options.body) headers.set("Content-Type", "application/json");
      const response = await fetch(path, { ...options, headers });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || `HTTP ${response.status}`);
      return data;
    };
    const showError = (error) => { byId("message").textContent = error.message; };

    byId("loadInstances").addEventListener("click", async () => {
      byId("message").textContent = "Loading instances...";
      byId("instances").replaceChildren();
      try {
        const region = encodeURIComponent(byId("region").value.trim());
        const instances = await api(`/instances?region=${region}`);
        for (const instance of instances) {
          const row = document.createElement("tr");
          for (const value of [
            instance.name, instance.instance_id, instance.state, instance.instance_type,
            instance.private_ip || "", instance.public_ip || ""
          ]) {
            const cell = document.createElement("td");
            cell.textContent = value;
            row.appendChild(cell);
          }
          const action = document.createElement("td");
          const select = document.createElement("button");
          select.textContent = "Select";
          select.addEventListener("click", () => {
            byId("instanceId").value = instance.instance_id;
            byId("message").textContent = `Selected ${instance.instance_id}`;
          });
          action.appendChild(select);
          if (
            instance.managed_by_api &&
            !["shutting-down", "terminated"].includes(instance.state)
          ) {
            const terminate = document.createElement("button");
            terminate.textContent = "Terminate";
            terminate.addEventListener("click", async () => {
              if (!window.confirm(
                `Terminate EC2 instance ${instance.instance_id}? This cannot be undone.`
              )) return;
              terminate.disabled = true;
              byId("message").textContent = `Requesting termination for ${instance.instance_id}...`;
              try {
                const region = byId("region").value.trim();
                const result = await api(
                  `/instances/${encodeURIComponent(instance.instance_id)}/terminate`,
                  {
                    method: "POST",
                    body: JSON.stringify({ region, confirm: true })
                  }
                );
                if (byId("instanceId").value === instance.instance_id) {
                  byId("instanceId").value = "";
                }
                byId("message").textContent = result.message;
                terminate.textContent = "Termination requested";
              } catch (error) {
                terminate.disabled = false;
                showError(error);
              }
            });
            action.appendChild(terminate);
          }
          row.appendChild(action);
          byId("instances").appendChild(row);
        }
        byId("message").textContent = `${instances.length} instance(s) found.`;
      } catch (error) { showError(error); }
    });

    byId("runCommands").addEventListener("click", async () => {
      const instanceId = byId("instanceId").value;
      const commands = byId("commands").value.split("\\n").map((line) => line.trim()).filter(Boolean);
      if (!instanceId || !commands.length) {
        byId("message").textContent = "Select an instance and enter at least one command.";
        return;
      }
      byId("message").textContent = "Submitting command...";
      byId("output").textContent = "";
      try {
        const region = byId("region").value.trim();
        const submitted = await api(`/instances/${encodeURIComponent(instanceId)}/commands`, {
          method: "POST",
          body: JSON.stringify({ region, commands })
        });
        byId("message").textContent = `Command ${submitted.command_id}: ${submitted.status}`;
        for (let attempt = 0; attempt < 20; attempt++) {
          await new Promise((resolve) => setTimeout(resolve, 2000));
          const result = await api(
            `/instances/${encodeURIComponent(instanceId)}/commands/${encodeURIComponent(submitted.command_id)}?region=${encodeURIComponent(region)}`
          );
          byId("message").textContent = `Command ${submitted.command_id}: ${result.status}`;
          byId("output").textContent =
            `STDOUT:\\n${result.standard_output || ""}\\nSTDERR:\\n${result.standard_error || ""}`;
          if (!["Pending", "InProgress", "Delayed", "Cancelling"].includes(result.status)) return;
        }
        byId("message").textContent += " (Still running; check again later.)";
      } catch (error) { showError(error); }
    });

    byId("connectTerminal").addEventListener("click", () => {
      const instanceId = byId("instanceId").value;
      if (!instanceId) {
        byId("message").textContent = "Select an instance first.";
        return;
      }
      if (typeof Terminal === "undefined") {
        byId("message").textContent = "Could not load the terminal UI. Check your internet connection and refresh.";
        return;
      }
      if (terminalSocket && terminalSocket.readyState === WebSocket.OPEN) return;
      if (!terminal) {
        terminal = new Terminal({ cursorBlink: true, cols: 80, rows: 24 });
        terminal.open(byId("terminal"));
        terminal.onData(sendTerminalInput);
        terminal.onResize(({ cols, rows }) => {
          if (terminalSocket && terminalSocket.readyState === WebSocket.OPEN) {
            terminalSocket.send(JSON.stringify({ type: "resize", cols, rows }));
          }
        });
      }
      terminal.clear();
      terminal.write("Connecting to the EC2 instance through Systems Manager...\\r\\n");
      const protocol = location.protocol === "https:" ? "wss:" : "ws:";
      const region = encodeURIComponent(byId("region").value.trim());
      terminalSocket = new WebSocket(
        `${protocol}//${location.host}/ws/instances/${encodeURIComponent(instanceId)}?region=${region}`
      );
      byId("connectTerminal").disabled = true;
      byId("disconnectTerminal").disabled = false;
      terminalSocket.onopen = () => {
        byId("message").textContent = "Interactive session connected.";
        terminalSocket.send(JSON.stringify({
          type: "resize", cols: terminal.cols, rows: terminal.rows
        }));
      };
      terminalSocket.onmessage = (event) => terminal.write(event.data);
      terminalSocket.onerror = () => {
        byId("message").textContent = "Terminal connection failed. Check the server output and AWS/SSM setup.";
      };
      terminalSocket.onclose = () => {
        byId("connectTerminal").disabled = false;
        byId("disconnectTerminal").disabled = true;
        byId("message").textContent = "Interactive session closed.";
      };
    });

    byId("disconnectTerminal").addEventListener("click", () => {
      if (terminalSocket) terminalSocket.close();
    });

    byId("copyTerminalSelection").addEventListener("click", async () => {
      if (!terminal) {
        byId("message").textContent = "Connect to a terminal and select text first.";
        return;
      }
      const selection = terminal.getSelection();
      if (!selection) {
        byId("message").textContent = "Select terminal text to copy.";
        return;
      }
      try {
        await navigator.clipboard.writeText(selection);
        byId("message").textContent = "Terminal selection copied.";
      } catch (error) {
        byId("message").textContent = "Clipboard access was blocked by the browser. Try Ctrl+Shift+C.";
      }
    });

    byId("pasteClipboard").addEventListener("click", async () => {
      if (!terminal || !terminalSocket || terminalSocket.readyState !== WebSocket.OPEN) {
        byId("message").textContent = "Connect to the EC2 terminal before pasting.";
        return;
      }
      try {
        const text = await navigator.clipboard.readText();
        if (text.length > maxTerminalInputLength) {
          byId("message").textContent = "Clipboard text is too large to paste (maximum 256 KB).";
          return;
        }
        terminal.paste(text);
      } catch (error) {
        byId("message").textContent = "Clipboard access was blocked. Try Ctrl+Shift+V inside the terminal.";
      }
    });

    byId("createStateBucket").addEventListener("click", async () => {
      const bucket = byId("bucketName").value.trim();
      const region = byId("region").value.trim();
      if (!bucket) {
        byId("bucketMessage").textContent = "Enter a globally unique S3 bucket name.";
        return;
      }
      if (!window.confirm(
        `Create S3 bucket ${bucket} in ${region}?`
      )) return;
      byId("createStateBucket").disabled = true;
      byId("bucketMessage").textContent = "Creating the S3 bucket...";
      try {
        const result = await api("/buckets/kops-state", {
          method: "POST",
          body: JSON.stringify({ bucket, region, confirm: true })
        });
        byId("bucketMessage").textContent = result.message;
      } catch (error) {
        if (error.message.includes("already taken globally")) {
          const suffix = Math.random().toString(36).slice(2, 10);
          const prefix = bucket.replace(/-+$/, "").slice(0, 54);
          const suggestion = `${prefix}-${suffix}`;
          byId("bucketName").value = suggestion;
          byId("bucketMessage").textContent =
            `${error.message} Suggested name filled in: ${suggestion}. Review it and retry.`;
        } else {
          byId("bucketMessage").textContent = error.message;
        }
      } finally {
        byId("createStateBucket").disabled = false;
      }
    });

    byId("deleteStateBucket").addEventListener("click", async () => {
      const bucket = byId("bucketName").value.trim();
      const region = byId("region").value.trim();
      if (!bucket) {
        byId("bucketDeleteMessage").textContent = "Enter the bucket name to delete.";
        return;
      }
      const confirmation = window.prompt(
        `This permanently deletes all objects, versions, and bucket ${bucket}. Type the bucket name to continue.`
      );
      if (confirmation !== bucket) {
        byId("bucketDeleteMessage").textContent = "Deletion cancelled; the bucket was not changed.";
        return;
      }
      byId("deleteStateBucket").disabled = true;
      byId("bucketDeleteMessage").textContent = "Deleting all bucket objects and versions...";
      try {
        const result = await api("/buckets/kops-state/delete", {
          method: "POST",
          body: JSON.stringify({ bucket, region, confirm_bucket: confirmation })
        });
        byId("bucketDeleteMessage").textContent = result.message;
      } catch (error) {
        byId("bucketDeleteMessage").textContent = error.message;
      } finally {
        byId("deleteStateBucket").disabled = false;
      }
    });

    byId("grantBucketPermission").addEventListener("click", async () => {
      const bucket = byId("bucketName").value.trim();
      if (!bucket) {
        byId("message").textContent = "Enter the bucket name first.";
        return;
      }
      if (!window.confirm(
        `Add only s3:CreateBucket for ${bucket} to FastApiEc2SsmRole?`
      )) return;
      byId("grantBucketPermission").disabled = true;
      byId("message").textContent = "Updating the EC2 role policy...";
      try {
        const result = await api("/permissions/kops-state-bucket", {
          method: "POST",
          body: JSON.stringify({ bucket, confirm: true })
        });
        byId("message").textContent = result.message;
      } catch (error) {
        showError(error);
      } finally {
        byId("grantBucketPermission").disabled = false;
      }
    });
  </script>
</body>
</html>
""")
    response.set_cookie(
        key=UI_SESSION_COOKIE,
        value=UI_SESSION_TOKEN,
        max_age=3600,
        httponly=True,
        samesite="strict",
        secure=False,
        path="/",
    )
    return response


@app.post(
    "/buckets/kops-state",
    dependencies=[Depends(verify_api_key)],
)
def create_kops_state_bucket(request: BucketCreateRequest):
    if not is_valid_s3_bucket_name(request.bucket):
        raise HTTPException(
            status_code=422,
            detail=(
                "Bucket names must be 3-63 characters, use lowercase letters, numbers, "
                "and hyphens, and start and end with a letter or number."
            ),
        )
    if not re.fullmatch(r"[a-z0-9-]+", request.region):
        raise HTTPException(status_code=422, detail="Invalid AWS region.")
    if not request.confirm:
        raise HTTPException(
            status_code=400,
            detail=f"Confirm creation of the S3 bucket {request.bucket}.",
        )

    bucket_created = False
    try:
        s3 = boto3.Session(region_name=request.region).client("s3")
        if request.region == "us-east-1":
            s3.create_bucket(Bucket=request.bucket)
        else:
            s3.create_bucket(
                Bucket=request.bucket,
                CreateBucketConfiguration={"LocationConstraint": request.region},
            )
        bucket_created = True
        s3.put_bucket_tagging(
            Bucket=request.bucket,
            Tagging={
                "TagSet": [
                    {"Key": MANAGED_BY_TAG_KEY, "Value": MANAGED_BY_TAG_VALUE},
                ],
            },
        )
        return {
            "bucket": request.bucket,
            "region": request.region,
            "created": True,
            "message": (
                f"Created S3 bucket {request.bucket} in {request.region}. "
                f"Use s3://{request.bucket} as the Kops state store."
            ),
        }
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "AWSClientError")
        if bucket_created:
            logger.exception("Created S3 bucket %s but could not tag it for managed cleanup", request.bucket)
            raise HTTPException(
                status_code=502,
                detail=(
                    f"Bucket {request.bucket} was created, but FastAPI could not mark it for safe cleanup. "
                    "Grant s3:PutBucketTagging to the local AWS identity. The bucket was not deleted."
                ),
            ) from exc
        if error_code == "BucketAlreadyOwnedByYou":
            return {
                "bucket": request.bucket,
                "region": request.region,
                "created": False,
                "message": f"Your AWS account already owns bucket {request.bucket}.",
            }
        if error_code == "BucketAlreadyExists":
            logger.info("S3 bucket name is unavailable globally: %s", request.bucket)
            raise HTTPException(
                status_code=409,
                detail=(
                    f"The bucket name {request.bucket} is already taken globally. "
                    "Enter a different globally unique name and retry."
                ),
            ) from exc
        logger.exception("AWS failed to create S3 bucket %s", request.bucket)
        if error_code in {"AccessDenied", "AccessDeniedException"}:
            raise HTTPException(
                status_code=403,
                detail=(
                    "The local AWS profile is not authorized to create this bucket. "
                    f"It needs s3:CreateBucket on arn:aws:s3:::{request.bucket}."
                ),
            ) from exc
        if error_code == "IllegalLocationConstraintException":
            raise HTTPException(
                status_code=422,
                detail=f"AWS rejected the bucket region {request.region}.",
            ) from exc
        raise HTTPException(
            status_code=502,
            detail=f"AWS request failed ({error_code}) while creating the bucket.",
        ) from exc


@app.post(
    "/buckets/kops-state/delete",
    dependencies=[Depends(verify_api_key)],
)
def delete_kops_state_bucket(request: BucketDeleteRequest):
    if not is_valid_s3_bucket_name(request.bucket):
        raise HTTPException(status_code=422, detail="Invalid S3 bucket name.")
    if not re.fullmatch(r"[a-z0-9-]+", request.region):
        raise HTTPException(status_code=422, detail="Invalid AWS region.")
    if request.confirm_bucket != request.bucket:
        raise HTTPException(
            status_code=400,
            detail="Type the exact bucket name to confirm permanent deletion.",
        )

    try:
        s3 = boto3.Session(region_name=request.region).client("s3")
        tagging = s3.get_bucket_tagging(Bucket=request.bucket)
        tags = {tag["Key"]: tag["Value"] for tag in tagging.get("TagSet", [])}
        if tags.get(MANAGED_BY_TAG_KEY) != MANAGED_BY_TAG_VALUE:
            raise HTTPException(
                status_code=403,
                detail="This bucket was not created and tagged by this API; it was not deleted.",
            )

        paginator = s3.get_paginator("list_object_versions")
        pending_objects = []
        deleted_count = 0
        for page in paginator.paginate(Bucket=request.bucket):
            for item_type in ("Versions", "DeleteMarkers"):
                for item in page.get(item_type, []):
                    pending_objects.append(
                        {"Key": item["Key"], "VersionId": item["VersionId"]}
                    )
                    if len(pending_objects) == 1000:
                        deleted_count += delete_s3_object_batch(
                            s3,
                            request.bucket,
                            pending_objects,
                        )
                        pending_objects = []

        if pending_objects:
            deleted_count += delete_s3_object_batch(
                s3,
                request.bucket,
                pending_objects,
            )

        s3.delete_bucket(Bucket=request.bucket)
        return {
            "bucket": request.bucket,
            "deleted_object_versions": deleted_count,
            "message": (
                f"Deleted bucket {request.bucket} and {deleted_count} object version(s) "
                "and delete marker(s)."
            ),
        }
    except HTTPException:
        raise
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "AWSClientError")
        if error_code == "NoSuchTagSet":
            raise HTTPException(
                status_code=403,
                detail="This bucket has no FastAPI ownership tag; it was not deleted.",
            ) from exc
        if error_code in {"NoSuchBucket", "NotFound"}:
            raise HTTPException(status_code=404, detail="S3 bucket was not found.") from exc
        logger.exception("AWS failed to delete S3 bucket %s", request.bucket)
        if error_code in {"AccessDenied", "AccessDeniedException"}:
            raise HTTPException(
                status_code=403,
                detail=(
                    "The local AWS identity needs s3:GetBucketTagging, s3:ListBucketVersions, "
                    "s3:DeleteObject, s3:DeleteObjectVersion, and s3:DeleteBucket "
                    "permissions for this bucket."
                ),
            ) from exc
        if error_code == "BucketNotEmpty":
            raise HTTPException(
                status_code=409,
                detail=(
                    "The bucket still has contents or new objects were added during deletion. "
                    "Retry after stopping writers."
                ),
            ) from exc
        raise HTTPException(
            status_code=502,
            detail=f"AWS request failed ({error_code}) while deleting the bucket.",
        ) from exc


@app.get("/instances", dependencies=[Depends(verify_api_key)])
def list_instances(region: str = "us-east-1"):
    if not re.fullmatch(r"[a-z0-9-]+", region):
        raise HTTPException(status_code=422, detail="Invalid AWS region.")

    try:
        ec2 = boto3.Session(region_name=region).client("ec2")
        instances = []
        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate():
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    tags = {
                        tag["Key"]: tag["Value"]
                        for tag in instance.get("Tags", [])
                    }
                    instances.append(
                        {
                            "instance_id": instance["InstanceId"],
                            "name": tags.get("Name", ""),
                            "state": instance["State"]["Name"],
                            "instance_type": instance["InstanceType"],
                            "private_ip": instance.get("PrivateIpAddress"),
                            "public_ip": instance.get("PublicIpAddress"),
                            "managed_by_api": (
                                tags.get(MANAGED_BY_TAG_KEY)
                                == MANAGED_BY_TAG_VALUE
                                or (region, instance["InstanceId"])
                                in LEGACY_TERMINATION_ALLOWLIST
                            ),
                        }
                    )
        return sorted(instances, key=lambda instance: (instance["name"], instance["instance_id"]))
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "AWSClientError")
        logger.exception("AWS failed to list EC2 instances")
        raise HTTPException(
            status_code=502,
            detail=f"AWS request failed ({error_code}); check the region and EC2 permissions.",
        ) from exc


@app.post(
    "/permissions/kops-state-bucket",
    dependencies=[Depends(verify_api_key)],
)
def grant_kops_bucket_create_permission(request: PermissionGrantRequest):
    if not is_valid_s3_bucket_name(request.bucket):
        raise HTTPException(status_code=422, detail="Invalid S3 bucket name.")
    if not request.confirm:
        raise HTTPException(
            status_code=400,
            detail=f"Confirm s3:CreateBucket for {request.bucket} before applying it.",
        )

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:CreateBucket",
                "Resource": f"arn:aws:s3:::{request.bucket}",
            }
        ],
    }

    try:
        iam = boto3.Session().client("iam")
        iam.put_role_policy(
            RoleName=EC2_ROLE_NAME,
            PolicyName="AllowCreateKopsStateBucket",
            PolicyDocument=json.dumps(policy),
        )
        return {
            "role": EC2_ROLE_NAME,
            "bucket": request.bucket,
            "message": (
                f"Granted s3:CreateBucket for {request.bucket} "
                f"to {EC2_ROLE_NAME}. Retry the kops bucket command."
            ),
        }
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "AWSClientError")
        logger.exception("AWS failed to update the EC2 role policy")
        if error_code in {"AccessDenied", "AccessDeniedException"}:
            raise HTTPException(
                status_code=403,
                detail=(
                    "The local AWS profile is not authorized to update this role. "
                    "It needs iam:PutRolePolicy on FastApiEc2SsmRole; an AWS administrator "
                    "must grant that permission if it is not already allowed."
                ),
            ) from exc
        raise HTTPException(
            status_code=502,
            detail=f"AWS request failed ({error_code}) while updating the role policy.",
        ) from exc


@app.post("/instances", dependencies=[Depends(verify_api_key)])
def create_instance(request: LaunchRequest):
    if not re.fullmatch(r"[a-z0-9-]+", request.region):
        raise HTTPException(status_code=422, detail="Invalid AWS region.")
    if not INSTANCE_PROFILE_NAME:
        raise HTTPException(
            status_code=500,
            detail="Set the EC2_INSTANCE_PROFILE environment variable.",
        )
    if INSTANCE_TYPE not in ALLOWED_INSTANCE_TYPES:
        raise HTTPException(
            status_code=500,
            detail="EC2_INSTANCE_TYPE must be t2.micro or t3.micro.",
        )

    try:
        session = boto3.Session(region_name=request.region)
        ssm = session.client("ssm")
        ec2 = session.client("ec2")

        ami_id = ssm.get_parameter(
            Name="/aws/service/ami-amazon-linux-latest/"
            "al2023-ami-kernel-default-x86_64"
        )["Parameter"]["Value"]

        result = ec2.run_instances(
            ImageId=ami_id,
            InstanceType=INSTANCE_TYPE,
            MinCount=1,
            MaxCount=1,
            IamInstanceProfile={"Name": INSTANCE_PROFILE_NAME},
            MetadataOptions={"HttpTokens": "required"},
            TagSpecifications=[
                {
                    "ResourceType": "instance",
                    "Tags": [
                        {"Key": "Name", "Value": request.name},
                        {
                            "Key": MANAGED_BY_TAG_KEY,
                            "Value": MANAGED_BY_TAG_VALUE,
                        },
                    ],
                }
            ],
        )

        instance = result["Instances"][0]
        instance_id = instance["InstanceId"]

        return {
            "instance_id": instance_id,
            "region": request.region,
            "state": instance["State"]["Name"],
            "connection": (
                "After the instance is running and registered with SSM, connect with: "
                f"aws ssm start-session --target {instance_id} "
                f"--region {request.region}"
            ),
        }

    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "AWSClientError")
        logger.exception("AWS failed to launch the EC2 instance")
        raise HTTPException(
            status_code=502,
            detail=f"AWS request failed ({error_code}); check your IAM permissions and region.",
        ) from exc


@app.post(
    "/instances/{instance_id}/terminate",
    dependencies=[Depends(verify_api_key)],
)
def terminate_managed_instance(instance_id: str, request: TerminateRequest):
    if not re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id):
        raise HTTPException(status_code=422, detail="Invalid EC2 instance ID.")
    if not re.fullmatch(r"[a-z0-9-]+", request.region):
        raise HTTPException(status_code=422, detail="Invalid AWS region.")
    if not request.confirm:
        raise HTTPException(
            status_code=400,
            detail="Confirm termination before deleting an EC2 instance.",
        )

    try:
        ec2 = boto3.Session(region_name=request.region).client("ec2")
        response = ec2.describe_instances(InstanceIds=[instance_id])
        instances = [
            instance
            for reservation in response.get("Reservations", [])
            for instance in reservation.get("Instances", [])
        ]
        if not instances:
            raise HTTPException(status_code=404, detail="EC2 instance was not found.")

        instance = instances[0]
        tags = {
            tag["Key"]: tag["Value"]
            for tag in instance.get("Tags", [])
        }
        if (
            tags.get(MANAGED_BY_TAG_KEY) != MANAGED_BY_TAG_VALUE
            and (request.region, instance_id) not in LEGACY_TERMINATION_ALLOWLIST
        ):
            raise HTTPException(
                status_code=403,
                detail="This instance is not API-managed or explicitly approved for cleanup.",
            )

        state = instance["State"]["Name"]
        if state in {"shutting-down", "terminated"}:
            return {
                "instance_id": instance_id,
                "state": state,
                "message": f"Instance {instance_id} is already {state}.",
            }

        result = ec2.terminate_instances(InstanceIds=[instance_id])
        new_state = result["TerminatingInstances"][0]["CurrentState"]["Name"]
        return {
            "instance_id": instance_id,
            "state": new_state,
            "message": (
                f"Termination requested for {instance_id}. AWS applies the attached "
                "EBS volumes' DeleteOnTermination settings."
            ),
        }
    except HTTPException:
        raise
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "AWSClientError")
        logger.exception("AWS failed to terminate EC2 instance %s", instance_id)
        if error_code == "InvalidInstanceID.NotFound":
            raise HTTPException(status_code=404, detail="EC2 instance was not found.") from exc
        if error_code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}:
            raise HTTPException(
                status_code=403,
                detail="The local AWS identity is not authorized to describe and terminate this EC2 instance.",
            ) from exc
        raise HTTPException(
            status_code=502,
            detail=f"AWS request failed ({error_code}) while terminating the instance.",
        ) from exc


@app.post(
    "/instances/{instance_id}/commands",
    dependencies=[Depends(verify_api_key)],
)
def run_instance_commands(instance_id: str, request: CommandRequest):
    if not re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id):
        raise HTTPException(status_code=422, detail="Invalid EC2 instance ID.")
    if not re.fullmatch(r"[a-z0-9-]+", request.region):
        raise HTTPException(status_code=422, detail="Invalid AWS region.")
    if any(not command.strip() or len(command) > 1000 for command in request.commands):
        raise HTTPException(
            status_code=422,
            detail="Each command must contain 1 to 1000 non-whitespace characters.",
        )

    try:
        ssm = boto3.Session(region_name=request.region).client("ssm")
        response = ssm.send_command(
            InstanceIds=[instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": request.commands},
            TimeoutSeconds=600,
        )
        command_id = response["Command"]["CommandId"]
        return {
            "instance_id": instance_id,
            "command_id": command_id,
            "status": response["Command"]["Status"],
            "result_url": (
                f"/instances/{instance_id}/commands/{command_id}"
                f"?region={request.region}"
            ),
        }
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "AWSClientError")
        logger.exception("AWS failed to send the SSM command")
        raise HTTPException(
            status_code=502,
            detail=f"AWS request failed ({error_code}); check SSM registration and IAM permissions.",
        ) from exc


@app.get(
    "/instances/{instance_id}/commands/{command_id}",
    dependencies=[Depends(verify_api_key)],
)
def get_command_result(
    instance_id: str,
    command_id: str,
    region: str = "us-east-1",
):
    if not re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id):
        raise HTTPException(status_code=422, detail="Invalid EC2 instance ID.")
    if not re.fullmatch(r"[a-z0-9-]+", region):
        raise HTTPException(status_code=422, detail="Invalid AWS region.")

    try:
        ssm = boto3.Session(region_name=region).client("ssm")
        invocation = ssm.get_command_invocation(
            CommandId=command_id,
            InstanceId=instance_id,
        )
        return {
            "instance_id": instance_id,
            "command_id": command_id,
            "status": invocation["Status"],
            "response_code": invocation.get("ResponseCode"),
            "standard_output": invocation.get("StandardOutputContent", ""),
            "standard_error": invocation.get("StandardErrorContent", ""),
        }
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "AWSClientError")
        if error_code == "InvocationDoesNotExist":
            return {
                "instance_id": instance_id,
                "command_id": command_id,
                "status": "Pending",
                "standard_output": "",
                "standard_error": "",
            }
        logger.exception("AWS failed to get the SSM command result")
        raise HTTPException(
            status_code=502,
            detail=f"AWS request failed ({error_code}); check the command ID and IAM permissions.",
        ) from exc


def find_session_manager_plugin() -> str:
    plugin = shutil.which("session-manager-plugin")
    if plugin:
        return plugin

    install_path = os.path.join(
        os.environ.get("ProgramFiles", r"C:\Program Files"),
        "Amazon",
        "SessionManagerPlugin",
        "bin",
        "session-manager-plugin.exe",
    )
    if os.path.isfile(install_path):
        return install_path

    raise RuntimeError(
        "AWS Session Manager plugin is not installed. Install it from "
        "https://docs.aws.amazon.com/systems-manager/latest/userguide/"
        "install-plugin-windows.html, then restart FastAPI."
    )


def start_ssm_terminal(instance_id: str, region: str):
    if os.name != "nt":
        raise RuntimeError("The browser terminal currently requires Windows.")

    from winpty import PtyProcess

    plugin = find_session_manager_plugin()
    session = boto3.Session(region_name=region)
    ssm = session.client("ssm")
    session_response = ssm.start_session(Target=instance_id)
    session_id = session_response["SessionId"]
    plugin_response = {
        key: session_response[key]
        for key in ("SessionId", "StreamUrl", "TokenValue")
        if key in session_response
    }
    response_env_name = "AWS_SSM_START_SESSION_RESPONSE"
    plugin_env = os.environ.copy()
    plugin_env[response_env_name] = json.dumps(plugin_response)
    profile = (
        os.getenv("AWS_PROFILE")
        or os.getenv("AWS_DEFAULT_PROFILE")
        or "default"
    )
    plugin_args = [
        plugin,
        response_env_name,
        region,
        "StartSession",
        profile,
        json.dumps({"Target": instance_id}, separators=(",", ":")),
        ssm.meta.endpoint_url,
    ]

    try:
        process = PtyProcess.spawn(
            plugin_args,
            dimensions=(24, 80),
            env=plugin_env,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        logger.exception("Could not start the AWS Session Manager plugin process")
        try:
            ssm.terminate_session(SessionId=session_id)
        except ClientError:
            logger.exception("Could not clean up the failed SSM session")
        raise RuntimeError(
            f"Could not start the AWS Session Manager plugin ({type(exc).__name__}: {exc})."
        ) from exc

    return ssm, session_id, process


@app.websocket("/ws/instances/{instance_id}")
async def interactive_terminal(
    websocket: WebSocket,
    instance_id: str,
    region: str = "us-east-1",
):
    host = websocket.headers.get("host", "")
    origin = websocket.headers.get("origin", "")
    ui_session = websocket.cookies.get(UI_SESSION_COOKIE)
    if (
        not host
        or origin != f"http://{host}"
        or not ui_session
        or not hmac.compare_digest(ui_session, UI_SESSION_TOKEN)
    ):
        await websocket.close(code=1008)
        return
    if not re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id):
        await websocket.close(code=1008)
        return
    if not re.fullmatch(r"[a-z0-9-]+", region):
        await websocket.close(code=1008)
        return

    await websocket.accept()
    try:
        ssm, session_id, process = await asyncio.to_thread(
            start_ssm_terminal,
            instance_id,
            region,
        )
    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code", "AWSClientError")
        logger.exception("AWS failed to start the interactive SSM session")
        await websocket.send_text(
            f"\r\nAWS could not start the session ({error_code}). "
            "Check SSM permissions and instance registration.\r\n"
        )
        await websocket.close(code=1011)
        return
    except RuntimeError as exc:
        await websocket.send_text(f"\r\n{exc}\r\n")
        await websocket.close(code=1011)
        return

    async def send_terminal_output():
        while process.isalive():
            try:
                output = await asyncio.to_thread(process.read, 4096)
            except EOFError:
                return
            if output:
                await websocket.send_text(output)

    async def receive_terminal_input():
        while True:
            raw_message = await websocket.receive_text()
            if len(raw_message) > 16384:
                await websocket.close(code=1009)
                return
            try:
                message = json.loads(raw_message)
            except json.JSONDecodeError:
                await websocket.send_text("\r\nInvalid terminal message.\r\n")
                continue
            if not isinstance(message, dict):
                continue

            if message.get("type") == "input":
                data = message.get("data")
                if isinstance(data, str) and len(data) <= 8192:
                    await asyncio.to_thread(process.write, data)
            elif message.get("type") == "resize":
                cols = message.get("cols")
                rows = message.get("rows")
                if (
                    isinstance(cols, int)
                    and isinstance(rows, int)
                    and 10 <= cols <= 300
                    and 5 <= rows <= 100
                ):
                    await asyncio.to_thread(process.setwinsize, rows, cols)

    output_task = asyncio.create_task(send_terminal_output())
    input_task = asyncio.create_task(receive_terminal_input())
    try:
        done, pending = await asyncio.wait(
            {output_task, input_task},
            timeout=SESSION_MAX_DURATION_SECONDS,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if not done:
            await websocket.send_text(
                "\r\nSession ended after the three-hour maximum duration.\r\n"
            )
        for task in pending:
            task.cancel()
        for task in done:
            try:
                task.result()
            except WebSocketDisconnect:
                pass
            except RuntimeError as exc:
                logger.warning("The interactive SSM terminal ended: %s", exc)
    finally:
        for task in (output_task, input_task):
            if not task.done():
                task.cancel()
        try:
            await asyncio.to_thread(process.close, force=True)
        except (OSError, RuntimeError):
            logger.exception("Could not close the terminal process")
        try:
            await asyncio.to_thread(ssm.terminate_session, SessionId=session_id)
        except ClientError:
            logger.exception("Could not terminate the SSM session")
        try:
            await websocket.close()
        except (RuntimeError, WebSocketDisconnect):
            pass
