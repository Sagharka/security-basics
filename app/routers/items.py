import re
import sqlite3
from typing import List, Optional

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field, field_validator

from app.database import get_db

router = APIRouter(prefix="/items", tags=["items"])

# "<" followed by a letter, "/", "!" or "?" starts a tag; "3 < 5" does not.
# A tag that is never closed is removed up to the end of the text.
HTML_TAG = re.compile(r"<[a-zA-Z/!?][^>]*(?:>|$)")


def sanitize(text: str) -> str:
    """Remove HTML tags and the whitespace around the text."""
    previous = None
    # Repeat, because removing one tag can join two halves into a new one:
    # "<<b>script>" becomes "<script>" after the first pass
    while text != previous:
        previous = text
        text = HTML_TAG.sub("", text)
    return text.strip()


# ---------- Schemas ----------


class ItemCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: Optional[str] = Field(default=None, max_length=500)

    @field_validator("name", "description")
    @classmethod
    def remove_html(cls, value: Optional[str]) -> Optional[str]:
        """Clean the input before it is stored, which prevents stored XSS."""
        return None if value is None else sanitize(value)

    @field_validator("name")
    @classmethod
    def name_not_empty(cls, value: str) -> str:
        """The name can be empty after cleaning, for example "<b></b>"."""
        if not value:
            raise ValueError("name must contain text, not only spaces or HTML tags")
        return value


class ItemResponse(BaseModel):
    id: int
    name: str
    description: Optional[str] = None


# ---------- Endpoints ----------


@router.get("", response_model=List[ItemResponse])
def list_items(
    search: Optional[str] = None, db: sqlite3.Connection = Depends(get_db)
):
    # WHY PARAMETERIZED QUERIES PREVENT SQL INJECTION
    #
    # VULNERABLE - never do this. The input becomes part of the SQL code:
    #
    #     db.execute(f"SELECT * FROM items WHERE name = '{search}'")
    #
    #   With search = "' OR '1'='1" the database receives
    #
    #     SELECT * FROM items WHERE name = '' OR '1'='1'
    #
    #   which is always true, so the attacker sees every row.
    #
    # SAFE - what this endpoint does. The SQL and the value are sent separately:
    #
    #     db.execute("SELECT * FROM items WHERE name = ?", (search,))
    #
    #   The database has already read the SQL when it receives the value, so the
    #   value can only be data. The same attack just looks for an item that is
    #   literally named "' OR '1'='1" and finds nothing.
    #
    # SQLAlchemy does this automatically: select(Item).where(Item.name == search)
    if search is None:
        rows = db.execute("SELECT id, name, description FROM items ORDER BY id")
    else:
        rows = db.execute(
            "SELECT id, name, description FROM items WHERE name LIKE ? ORDER BY id",
            (f"%{search}%",),
        )
    return [dict(row) for row in rows]


@router.post("", response_model=ItemResponse, status_code=status.HTTP_201_CREATED)
def create_item(payload: ItemCreate, db: sqlite3.Connection = Depends(get_db)):
    # payload is already sanitized by the validators of ItemCreate
    cursor = db.execute(
        "INSERT INTO items (name, description) VALUES (?, ?)",
        (payload.name, payload.description),
    )
    db.commit()
    return {
        "id": cursor.lastrowid,
        "name": payload.name,
        "description": payload.description,
    }
