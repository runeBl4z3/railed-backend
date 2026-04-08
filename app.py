import os
import hmac
import hashlib
import json
import requests
from flask import Flask, request, jsonify, redirect, session
from flask_cors import CORS
from supabase import create_client
from dotenv import load_dotenv
from datetime import datetime

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-secret-change-in-prod")
CORS(app, supports_credentials=True, origins=[
    os.getenv("FRONTEND_URL", "http://localhost:5173"),
    "https://runeBl4z3.github.io"
])

# ── Supabase ──────────────────────────────────────────────────────────────────
supabase = create_client(
    os.getenv("SUPABASE_URL"),
    os.getenv("SUPABASE_SERVICE_KEY")
)

# ── GitHub OAuth config ───────────────────────────────────────────────────────
GH_CLIENT_ID     = os.getenv("GITHUB_CLIENT_ID")
GH_CLIENT_SECRET = os.getenv("GITHUB_CLIENT_SECRET")
GH_REDIRECT_URI  = os.getenv("GITHUB_REDIRECT_URI")  # e.g. https://your-backend.onrender.com/auth/callback

# ── Helpers ───────────────────────────────────────────────────────────────────
def gh_headers(token):
    return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}

def detect_stack(repo_contents):
    """Detect the runtime/framework from repo file listing."""
    files = [f["name"].lower() for f in repo_contents]
    if "requirements.txt" in files or "pyproject.toml" in files:
        return "python"
    if "package.json" in files:
        return "node"
    if "dockerfile" in files:
        return "docker"
    if "go.mod" in files:
        return "go"
    if "cargo.toml" in files:
        return "rust"
    return "unknown"

def get_user_from_session():
    token = session.get("access_token")
    if not token:
        return None, None
    r = requests.get("https://api.github.com/user", headers=gh_headers(token))
    if r.status_code != 200:
        return None, None
    return r.json(), token

# ═══════════════════════════════════════════════════════════════════════════════
# AUTH
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/auth/login")
def auth_login():
    """Redirect to GitHub OAuth."""
    scope = "repo,read:user,user:email"
    url = f"https://github.com/login/oauth/authorize?client_id={GH_CLIENT_ID}&redirect_uri={GH_REDIRECT_URI}&scope={scope}"
    return redirect(url)

@app.route("/auth/callback")
def auth_callback():
    """GitHub OAuth callback — exchange code for token."""
    code = request.args.get("code")
    if not code:
        return jsonify({"error": "No code provided"}), 400

    r = requests.post("https://github.com/login/oauth/access_token", json={
        "client_id": GH_CLIENT_ID,
        "client_secret": GH_CLIENT_SECRET,
        "code": code,
        "redirect_uri": GH_REDIRECT_URI,
    }, headers={"Accept": "application/json"})

    data = r.json()
    token = data.get("access_token")
    if not token:
        return jsonify({"error": "OAuth failed", "detail": data}), 400

    # Get GitHub user info
    user_r = requests.get("https://api.github.com/user", headers=gh_headers(token))
    user = user_r.json()

    # Upsert user in Supabase
    supabase.table("users").upsert({
        "github_id": str(user["id"]),
        "username": user["login"],
        "avatar_url": user.get("avatar_url"),
        "email": user.get("email"),
        "access_token": token,
        "updated_at": datetime.utcnow().isoformat(),
    }, on_conflict="github_id").execute()

    session["access_token"] = token
    session["github_id"] = str(user["id"])

    frontend = os.getenv("FRONTEND_URL", "http://localhost:5173")
    return redirect(f"{frontend}?auth=success")

@app.route("/auth/me")
def auth_me():
    """Return current logged-in user."""
    user, token = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401
    return jsonify({
        "id": str(user["id"]),
        "username": user["login"],
        "avatar_url": user.get("avatar_url"),
        "email": user.get("email"),
    })

@app.route("/auth/logout", methods=["POST"])
def auth_logout():
    session.clear()
    return jsonify({"ok": True})

# ═══════════════════════════════════════════════════════════════════════════════
# REPOS
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/repos")
def list_repos():
    """List user's GitHub repos with stack detection."""
    user, token = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401

    r = requests.get(
        "https://api.github.com/user/repos?sort=updated&per_page=50&type=owner",
        headers=gh_headers(token)
    )
    repos = r.json()

    result = []
    for repo in repos:
        result.append({
            "id": repo["id"],
            "name": repo["name"],
            "full_name": repo["full_name"],
            "private": repo["private"],
            "description": repo.get("description"),
            "language": repo.get("language"),
            "default_branch": repo.get("default_branch", "main"),
            "updated_at": repo.get("updated_at"),
            "url": repo["html_url"],
        })

    return jsonify(result)

@app.route("/repos/<owner>/<repo>/detect")
def detect_repo_stack(owner, repo):
    """Detect the stack of a repo by reading its root files."""
    _, token = get_user_from_session()
    if not token:
        return jsonify({"error": "Not authenticated"}), 401

    r = requests.get(
        f"https://api.github.com/repos/{owner}/{repo}/contents/",
        headers=gh_headers(token)
    )
    if r.status_code != 200:
        return jsonify({"error": "Cannot read repo"}), 400

    contents = r.json()
    stack = detect_stack(contents)
    files = [f["name"] for f in contents]

    build_cmd, start_cmd, port = "", "", "3000"
    if stack == "python":
        build_cmd = "pip install -r requirements.txt"
        start_cmd = "gunicorn app:app" if "app.py" in files else "python main.py"
        port = "8000"
    elif stack == "node":
        build_cmd = "npm install && npm run build"
        start_cmd = "npm start"
        port = "3000"
    elif stack == "docker":
        build_cmd = "docker build -t app ."
        start_cmd = "docker run -p 3000:3000 app"
        port = "3000"

    return jsonify({
        "stack": stack,
        "files": files,
        "build_command": build_cmd,
        "start_command": start_cmd,
        "port": port,
    })

# ═══════════════════════════════════════════════════════════════════════════════
# PROJECTS
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/projects", methods=["GET"])
def list_projects():
    user, _ = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401

    res = supabase.table("projects") \
        .select("*, services(*)") \
        .eq("owner_github_id", str(user["id"])) \
        .order("created_at", desc=True) \
        .execute()
    return jsonify(res.data)

@app.route("/projects", methods=["POST"])
def create_project():
    user, _ = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401

    body = request.json
    res = supabase.table("projects").insert({
        "name": body["name"],
        "owner_github_id": str(user["id"]),
        "created_at": datetime.utcnow().isoformat(),
    }).execute()
    return jsonify(res.data[0]), 201

@app.route("/projects/<project_id>", methods=["DELETE"])
def delete_project(project_id):
    user, _ = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401

    supabase.table("projects") \
        .delete() \
        .eq("id", project_id) \
        .eq("owner_github_id", str(user["id"])) \
        .execute()
    return jsonify({"ok": True})

# ═══════════════════════════════════════════════════════════════════════════════
# SERVICES
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/projects/<project_id>/services", methods=["POST"])
def create_service(project_id):
    """Create a service and trigger first deploy via GitHub Actions."""
    user, token = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401

    body = request.json  # name, repo_full_name, branch, stack, build_cmd, start_cmd, port, env_vars

    service = supabase.table("services").insert({
        "project_id": project_id,
        "name": body["name"],
        "repo_full_name": body["repo_full_name"],
        "branch": body.get("branch", "main"),
        "stack": body.get("stack", "unknown"),
        "build_command": body.get("build_command", ""),
        "start_command": body.get("start_command", ""),
        "port": body.get("port", "3000"),
        "status": "deploying",
        "created_at": datetime.utcnow().isoformat(),
    }).execute().data[0]

    # Store env vars
    env_vars = body.get("env_vars", [])
    if env_vars:
        supabase.table("env_vars").insert([
            {"service_id": service["id"], "key": v["key"], "value": v["value"]}
            for v in env_vars if v.get("key")
        ]).execute()

    # Trigger deploy
    deployment = _trigger_deploy(service, token, user["login"])
    return jsonify({"service": service, "deployment": deployment}), 201

@app.route("/services/<service_id>", methods=["GET"])
def get_service(service_id):
    user, _ = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401
    res = supabase.table("services").select("*").eq("id", service_id).single().execute()
    return jsonify(res.data)

@app.route("/services/<service_id>", methods=["PATCH"])
def update_service(service_id):
    user, _ = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401
    body = request.json
    allowed = ["name", "build_command", "start_command", "port", "branch"]
    patch = {k: v for k, v in body.items() if k in allowed}
    res = supabase.table("services").update(patch).eq("id", service_id).execute()
    return jsonify(res.data[0])

@app.route("/services/<service_id>", methods=["DELETE"])
def delete_service(service_id):
    user, _ = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401
    supabase.table("services").delete().eq("id", service_id).execute()
    return jsonify({"ok": True})

@app.route("/services/<service_id>/redeploy", methods=["POST"])
def redeploy_service(service_id):
    user, token = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401

    svc = supabase.table("services").select("*").eq("id", service_id).single().execute().data
    deployment = _trigger_deploy(svc, token, user["login"])
    return jsonify(deployment)

# ═══════════════════════════════════════════════════════════════════════════════
# ENV VARS
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/services/<service_id>/env", methods=["GET"])
def get_env(service_id):
    user, _ = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401
    res = supabase.table("env_vars").select("*").eq("service_id", service_id).execute()
    return jsonify(res.data)

@app.route("/services/<service_id>/env", methods=["POST"])
def set_env(service_id):
    user, _ = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401
    body = request.json
    # Upsert by key
    supabase.table("env_vars").upsert({
        "service_id": service_id,
        "key": body["key"],
        "value": body["value"],
    }, on_conflict="service_id,key").execute()
    return jsonify({"ok": True})

@app.route("/services/<service_id>/env/<key>", methods=["DELETE"])
def delete_env(service_id, key):
    user, _ = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401
    supabase.table("env_vars").delete().eq("service_id", service_id).eq("key", key).execute()
    return jsonify({"ok": True})

# ═══════════════════════════════════════════════════════════════════════════════
# DEPLOYMENTS & LOGS
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/services/<service_id>/deployments")
def list_deployments(service_id):
    user, _ = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401
    res = supabase.table("deployments") \
        .select("*") \
        .eq("service_id", service_id) \
        .order("created_at", desc=True) \
        .limit(20) \
        .execute()
    return jsonify(res.data)

@app.route("/deployments/<deployment_id>/logs")
def get_logs(deployment_id):
    """Fetch logs from GitHub Actions run."""
    user, token = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401

    dep = supabase.table("deployments").select("*").eq("id", deployment_id).single().execute().data
    run_id = dep.get("github_run_id")
    repo = dep.get("repo_full_name")

    if not run_id or not repo:
        return jsonify({"logs": [{"text": "No run ID found for this deployment.", "level": "warn"}]})

    # Get run jobs
    r = requests.get(
        f"https://api.github.com/repos/{repo}/actions/runs/{run_id}/jobs",
        headers=gh_headers(token)
    )
    if r.status_code != 200:
        return jsonify({"logs": [{"text": "Could not fetch logs from GitHub.", "level": "error"}]})

    jobs = r.json().get("jobs", [])
    logs = []
    for job in jobs:
        for step in job.get("steps", []):
            logs.append({
                "text": f"[{job['name']}] {step['name']} — {step['conclusion'] or step['status']}",
                "level": "error" if step.get("conclusion") == "failure" else "info",
                "t": step.get("started_at", ""),
            })

    return jsonify({"logs": logs, "run_url": f"https://github.com/{repo}/actions/runs/{run_id}"})

@app.route("/deployments/<deployment_id>/status")
def deployment_status(deployment_id):
    """Poll GitHub Actions run status and sync to Supabase."""
    user, token = get_user_from_session()
    if not user:
        return jsonify({"error": "Not authenticated"}), 401

    dep = supabase.table("deployments").select("*").eq("id", deployment_id).single().execute().data
    run_id = dep.get("github_run_id")
    repo = dep.get("repo_full_name")

    if not run_id:
        return jsonify({"status": dep.get("status", "unknown")})

    r = requests.get(
        f"https://api.github.com/repos/{repo}/actions/runs/{run_id}",
        headers=gh_headers(token)
    )
    run = r.json()
    gh_status = run.get("conclusion") or run.get("status", "in_progress")

    status_map = {
        "success": "success",
        "failure": "failed",
        "cancelled": "failed",
        "in_progress": "deploying",
        "queued": "deploying",
    }
    status = status_map.get(gh_status, "deploying")

    # Sync to DB
    supabase.table("deployments").update({"status": status}).eq("id", deployment_id).execute()
    if status in ("success", "failed"):
        supabase.table("services").update({
            "status": "running" if status == "success" else "crashed"
        }).eq("id", dep["service_id"]).execute()

    return jsonify({"status": status, "gh_status": gh_status, "run_url": run.get("html_url")})

# ═══════════════════════════════════════════════════════════════════════════════
# WEBHOOKS — auto-deploy on git push
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/webhooks/github", methods=["POST"])
def github_webhook():
    """Receive GitHub push webhook and trigger redeploy."""
    secret = os.getenv("GITHUB_WEBHOOK_SECRET", "").encode()
    sig = request.headers.get("X-Hub-Signature-256", "")
    body = request.get_data()

    if secret:
        expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return jsonify({"error": "Invalid signature"}), 401

    event = request.headers.get("X-GitHub-Event")
    if event != "push":
        return jsonify({"ok": True, "skipped": True})

    payload = request.json
    repo_full = payload["repository"]["full_name"]
    branch = payload["ref"].replace("refs/heads/", "")
    sha = payload["after"]
    commit_msg = payload["head_commit"]["message"] if payload.get("head_commit") else ""

    # Find matching services
    svcs = supabase.table("services") \
        .select("*, users!inner(access_token, username)") \
        .eq("repo_full_name", repo_full) \
        .eq("branch", branch) \
        .execute().data

    for svc in svcs:
        token = svc["users"]["access_token"]
        username = svc["users"]["username"]
        _trigger_deploy(svc, token, username, sha=sha, message=commit_msg)

    return jsonify({"ok": True, "triggered": len(svcs)})

# ═══════════════════════════════════════════════════════════════════════════════
# INTERNAL: trigger deploy
# ═══════════════════════════════════════════════════════════════════════════════

def _trigger_deploy(service, token, username, sha=None, message=None):
    """Dispatch GitHub Actions workflow and record deployment."""
    repo = service["repo_full_name"]
    branch = service.get("branch", "main")

    # Get latest commit SHA if not provided
    if not sha:
        r = requests.get(
            f"https://api.github.com/repos/{repo}/commits/{branch}",
            headers=gh_headers(token)
        )
        if r.status_code == 200:
            data = r.json()
            sha = data["sha"][:7]
            message = data["commit"]["message"].split("\n")[0]

    # Get env vars for this service
    env_res = supabase.table("env_vars").select("key,value").eq("service_id", service["id"]).execute()
    env_dict = {v["key"]: v["value"] for v in (env_res.data or [])}

    # Dispatch the workflow
    dispatch_r = requests.post(
        f"https://api.github.com/repos/{repo}/actions/workflows/railed-deploy.yml/dispatches",
        headers=gh_headers(token),
        json={
            "ref": branch,
            "inputs": {
                "service_id": service["id"],
                "service_name": service["name"],
                "stack": service.get("stack", "unknown"),
                "build_command": service.get("build_command", ""),
                "start_command": service.get("start_command", ""),
                "port": str(service.get("port", "3000")),
                "env_vars": json.dumps(env_dict),
            }
        }
    )

    # Find the new run ID (poll briefly)
    run_id = None
    for _ in range(5):
        import time; time.sleep(2)
        runs_r = requests.get(
            f"https://api.github.com/repos/{repo}/actions/runs?branch={branch}&per_page=1",
            headers=gh_headers(token)
        )
        runs = runs_r.json().get("workflow_runs", [])
        if runs:
            run_id = runs[0]["id"]
            break

    deployment = supabase.table("deployments").insert({
        "service_id": service["id"],
        "repo_full_name": repo,
        "sha": sha or "unknown",
        "message": message or "Manual deploy",
        "status": "deploying",
        "github_run_id": str(run_id) if run_id else None,
        "triggered_by": username,
        "created_at": datetime.utcnow().isoformat(),
    }).execute().data[0]

    return deployment

if __name__ == "__main__":
    app.run(debug=True, port=5000)
