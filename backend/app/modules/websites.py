"""Module C (Frontend) / G (Backend): Website Management CRUD & Protection Toggles."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from app.db.database import get_db
from app.modules.auth import get_current_user, require_permission
from app.schemas import WebsiteCreateRequest, WebsiteUpdateRequest


router = APIRouter(prefix="/api/websites", tags=["Website Management"])


@router.get("")
def list_websites(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """List protected websites belonging to the user's organization with live traffic counts."""
    with get_db() as db:
        sites = db.fetchall(
            """
            SELECT w.*,
                   COALESCE((SELECT COUNT(*) FROM security_events e WHERE e.website_id = w.id AND e.action_taken IN ('blocked','rate_limited')), 0) AS blocked_count,
                   COALESCE((SELECT COUNT(*) FROM security_events e WHERE e.website_id = w.id), 0) AS total_events
            FROM websites w
            WHERE w.org_id = ?
            ORDER BY w.id DESC
            """,
            (current_user["org_id"],),
        )
    for site in sites:
        site["protection_enabled"] = bool(site["protection_enabled"])
    return {"websites": sites}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_website(
    payload: WebsiteCreateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_websites")),
) -> dict[str, Any]:
    """Add a new website and origin server to SentinelWAF protection."""
    domain = payload.domain.strip().lower()
    origin_url = payload.origin_url.strip()
    if not (origin_url.startswith("http://") or origin_url.startswith("https://")):
        raise HTTPException(status_code=400, detail="Origin server URL must start with http:// or https://")

    with get_db() as db:
        existing = db.fetchone(
            "SELECT id FROM websites WHERE org_id = ? AND domain = ?",
            (current_user["org_id"], domain),
        )
        if existing:
            raise HTTPException(status_code=409, detail="Website domain already configured")

        site_id = db.insert_returning_id(
            """
            INSERT INTO websites (org_id, name, domain, origin_url, protection_enabled, status)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                current_user["org_id"],
                payload.name.strip(),
                domain,
                origin_url,
                1 if payload.protection_enabled else 0,
                "active" if payload.protection_enabled else "paused",
            ),
        )
        site = db.fetchone("SELECT * FROM websites WHERE id = ?", (site_id,))
    site["protection_enabled"] = bool(site["protection_enabled"])  # type: ignore[index]
    return {"website": site}


@router.put("/{website_id}")
def update_website(
    website_id: int,
    payload: WebsiteUpdateRequest,
    current_user: dict[str, Any] = Depends(require_permission("manage_websites")),
) -> dict[str, Any]:
    """Update origin server, status, or enable/disable WAF protection on a website."""
    with get_db() as db:
        site = db.fetchone(
            "SELECT * FROM websites WHERE id = ? AND org_id = ?",
            (website_id, current_user["org_id"]),
        )
        if not site:
            raise HTTPException(status_code=404, detail="Website not found")

        new_name = payload.name.strip() if payload.name is not None else site["name"]
        new_origin = payload.origin_url.strip() if payload.origin_url is not None else site["origin_url"]
        if not (new_origin.startswith("http://") or new_origin.startswith("https://")):
            raise HTTPException(status_code=400, detail="Origin server URL must start with http:// or https://")

        new_prot = (
            (1 if payload.protection_enabled else 0)
            if payload.protection_enabled is not None
            else int(site["protection_enabled"])
        )
        if payload.status is not None:
            new_status = payload.status
        elif payload.protection_enabled is not None:
            new_status = "active" if payload.protection_enabled else "paused"
        else:
            new_status = site["status"]

        db.execute(
            """
            UPDATE websites
            SET name = ?, origin_url = ?, protection_enabled = ?, status = ?
            WHERE id = ? AND org_id = ?
            """,
            (new_name, new_origin, new_prot, new_status, website_id, current_user["org_id"]),
        )
        updated = db.fetchone("SELECT * FROM websites WHERE id = ?", (website_id,))
    updated["protection_enabled"] = bool(updated["protection_enabled"])  # type: ignore[index]
    return {"website": updated}


@router.delete("/{website_id}")
def delete_website(
    website_id: int,
    current_user: dict[str, Any] = Depends(require_permission("manage_websites")),
) -> dict[str, str]:
    """Remove a protected website from SentinelWAF."""
    with get_db() as db:
        site = db.fetchone(
            "SELECT id FROM websites WHERE id = ? AND org_id = ?",
            (website_id, current_user["org_id"]),
        )
        if not site:
            raise HTTPException(status_code=404, detail="Website not found")
        db.execute("DELETE FROM websites WHERE id = ? AND org_id = ?", (website_id, current_user["org_id"]))
    return {"message": "Website removed"}
