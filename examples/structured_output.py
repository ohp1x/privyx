"""Restore JSON from a simulated model reply before validating it with Pydantic."""

from __future__ import annotations

import asyncio
import json

from pydantic import BaseModel, Field, ValidationError

from privyx import Privyx


class Contact(BaseModel):
    id: int
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    active: bool


class ContactList(BaseModel):
    contacts: list[Contact]


async def main() -> None:
    original = {
        "contacts": [
            {"id": 1, "email": "ana@example.com", "active": True},
            {"id": 2, "email": "bob@example.com", "active": False},
        ]
    }
    app = Privyx(vault={"type": "memory"}, anchor={"secret": ""})
    masked = await app.masking.mask(json.dumps(original), fmt="json")
    reply = masked.text  # Simulate a model returning the JSON with its tokens intact.

    try:
        ContactList.model_validate_json(reply, strict=True)
    except ValidationError as exc:
        assert {(error["loc"], error["type"]) for error in exc.errors()} == {
            (("contacts", 0, "email"), "string_pattern_mismatch"),
            (("contacts", 1, "email"), "string_pattern_mismatch"),
        }
        print("Masked JSON rejected at both email fields.")
    else:
        raise AssertionError("Expected masked email addresses to fail validation")

    restored = await app.masking.unmask(reply, fmt="json", session=masked.session)
    contacts = ContactList.model_validate_json(restored, strict=True)
    assert contacts.model_dump() == original
    print(f"Restored JSON passed strict validation for {len(contacts.contacts)} contacts.")


if __name__ == "__main__":
    asyncio.run(main())
