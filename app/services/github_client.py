"""GitHub Checks API, PR Comments, and Auto-Fix PR Integration Service."""

import logging
from typing import Any, Dict, List, Optional

from github import Auth, Github, GithubException

from app.config import settings

logger = logging.getLogger("gatekeeper.services.github")


class GitHubClient:
    """GitHub API client managing Check Runs, PR comments, and Automated Fix PRs."""

    def __init__(self, repo_full_name: str, token: Optional[str] = None):
        self.repo_full_name = repo_full_name
        self.token = token or settings.GITHUB_APP_TOKEN
        self._gh = None
        self._repo = None

        if self.token and self.token != "default_github_token":
            try:
                auth = Auth.Token(self.token)
                self._gh = Github(auth=auth)
                self._repo = self._gh.get_repo(self.repo_full_name)
            except Exception as exc:
                logger.warning("Failed to initialize GitHub client for repo %s: %s", self.repo_full_name, exc)

    def create_check_run(self, head_sha: str, name: Optional[str] = None) -> Optional[int]:
        """
        Create a GitHub Check Run in 'in_progress' status.

        Returns check_run_id (int) or None if client unauthenticated.
        """
        check_name = name or settings.CHECK_RUN_NAME
        if not self._repo:
            logger.info("[Mock GitHub] Created Check Run '%s' for sha %s (ID: 99999)", check_name, head_sha[:7])
            return 99999

        try:
            check_run = self._repo.create_check_run(
                name=check_name,
                head_sha=head_sha,
                status="in_progress",
                output={
                    "title": f"{check_name} In Progress",
                    "summary": "GateKeeper AI is actively running multi-engine security scans and AST reachability analysis...",
                },
            )
            logger.info("Created GitHub Check Run %d for %s @ %s", check_run.id, self.repo_full_name, head_sha[:7])
            return check_run.id
        except GithubException as exc:
            logger.error("GitHub API error creating check run for %s: %s", self.repo_full_name, exc)
            return None

    def update_check_run(
        self,
        check_run_id: Optional[int],
        conclusion: str,  # "success", "failure", "neutral", "action_required"
        summary: str,
        text: str = "",
        annotations: Optional[List[Dict[str, Any]]] = None,
    ) -> bool:
        """Update Check Run with final conclusion and security report."""
        if not self._repo or not check_run_id or check_run_id == 99999:
            logger.info(
                "[Mock GitHub] Updated Check Run (ID: %s) -> conclusion: %s\nSummary: %s",
                check_run_id,
                conclusion,
                summary,
            )
            return True

        try:
            check_run = self._repo.get_check_run(check_run_id)
            output: Dict[str, Any] = {
                "title": f"Security Gate: {conclusion.upper()}",
                "summary": summary,
                "text": text,
            }
            if annotations:
                # GitHub allows max 50 annotations per update call
                output["annotations"] = annotations[:50]

            check_run.edit(
                status="completed",
                conclusion=conclusion,
                output=output,
            )
            logger.info("Updated Check Run %d to conclusion=%s for %s", check_run_id, conclusion, self.repo_full_name)
            return True
        except GithubException as exc:
            logger.error("GitHub API error updating check run %s: %s", check_run_id, exc)
            return False

    def post_pr_review_comments(
        self,
        pr_number: int,
        commit_sha: str,
        findings: List[Dict[str, Any]],
    ) -> bool:
        """Post review comments or consolidated security findings on the Pull Request."""
        if not findings:
            return True

        if not self._repo:
            logger.info("[Mock GitHub] Posted %d security findings on PR #%d", len(findings), pr_number)
            return True

        try:
            pr = self._repo.get_pull(pr_number)

            # Build markdown summary comment
            rows = []
            for f in findings:
                ftype = f.get("type", "FLAW")
                sev = f.get("effective_severity") or f.get("severity", "UNKNOWN")
                file_loc = f"{f.get('file')}:{f.get('line', 1)}"
                desc = f.get("description") or f.get("message") or f.get("title") or ""
                reach = f.get("reachability", "N/A")
                rows.append(f"| `{ftype}` | **{sev}** | `{file_loc}` | {desc[:100]} | `{reach}` |")

            table_md = "\n".join(rows)
            body = f"""### 🛡️ GateKeeper AI Security Flaws Detected

| Type | Severity | Location | Description | Reachability |
| :--- | :--- | :--- | :--- | :--- |
{table_md}

> *Automated remediation pull requests have been initiated for actionable code flaws.*
"""
            pr.create_issue_comment(body)
            logger.info("Posted findings summary table on PR #%d for %s", pr_number, self.repo_full_name)
            return True
        except GithubException as exc:
            logger.error("Failed to post PR review comment on PR #%d: %s", pr_number, exc)
            return False

    def create_fix_pull_request(
        self,
        base_branch: str,
        fix_branch: str,
        file_path: str,
        new_content: str,
        title: str,
        body: str,
    ) -> Optional[str]:
        """
        Create a new branch from base_branch, commit the AI-refactored file,
        and submit an automated Fix Pull Request.

        Returns the URL of the created PR, or None.
        """
        if not self._repo:
            mock_url = f"https://github.com/{self.repo_full_name}/pull/fix-preview"
            logger.info("[Mock GitHub] Created fix branch '%s' and Fix PR: %s", fix_branch, mock_url)
            return mock_url

        try:
            # 1. Get base branch commit SHA
            base_ref_obj = self._repo.get_git_ref(f"heads/{base_branch}")
            base_sha = base_ref_obj.object.sha

            # 2. Create new branch for fix
            try:
                self._repo.create_git_ref(ref=f"refs/heads/{fix_branch}", sha=base_sha)
            except GithubException:
                # Branch might already exist, update ref
                ref_obj = self._repo.get_git_ref(f"heads/{fix_branch}")
                ref_obj.edit(base_sha, force=True)

            # 3. Update file on fix branch
            try:
                file_contents = self._repo.get_contents(file_path, ref=fix_branch)
                self._repo.update_file(
                    path=file_path,
                    message=f"fix(security): autonomous fix by GateKeeper AI for {file_path}",
                    content=new_content,
                    sha=file_contents.sha,
                    branch=fix_branch,
                )
            except GithubException:
                # If file does not exist, create it
                self._repo.create_file(
                    path=file_path,
                    message=f"fix(security): autonomous fix by GateKeeper AI for {file_path}",
                    content=new_content,
                    branch=fix_branch,
                )

            # 4. Create Pull Request
            pr = self._repo.create_pull(
                title=title,
                body=body,
                base=base_branch,
                head=fix_branch,
            )
            logger.info("Successfully created Fix PR #%d (%s) on %s", pr.number, pr.html_url, self.repo_full_name)
            return pr.html_url
        except GithubException as exc:
            logger.error("Failed to create Fix PR on %s (branch: %s): %s", self.repo_full_name, fix_branch, exc)
            return None
