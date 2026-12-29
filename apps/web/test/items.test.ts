import type { ItemPayload } from "@relocker/crypto";
import { describe, expect, it } from "vitest";

import { expiryStatus, filterItems } from "../src/lib/items.js";
import type { VaultItem } from "../src/lib/vault-client.js";

const NOW = new Date("2026-11-26T12:00:00Z");

function apiKey(title: string, expiresAt?: string): ItemPayload {
  return { v: 1, type: "api_key", title, favorite: false, archived: false, service: "s", secretValue: "v", ...(expiresAt ? { expiresAt } : {}) };
}

function item(id: string, payload: ItemPayload | null, updatedAt = "2026-01-01T00:00:00Z"): VaultItem {
  return { id, collection: "vault", rowVersion: 1, createdAt: updatedAt, updatedAt, payload };
}

describe("expiry", () => {
  it("flags expired and soon-expiring keys, and treats a bare date as the end of that day", () => {
    expect(expiryStatus(apiKey("a", "2026-11-25"), NOW)).toMatchObject({ level: "expired", label: "Expired" });
    expect(expiryStatus(apiKey("b", "2026-11-26"), NOW)).toMatchObject({ level: "soon", label: "Expires today" });
    expect(expiryStatus(apiKey("c", "2026-11-27"), NOW)).toMatchObject({ level: "soon", label: "Expires tomorrow" });
    expect(expiryStatus(apiKey("d", "2026-12-20"), NOW)).toMatchObject({ level: "soon", label: "Expires in 24 days" });
    expect(expiryStatus(apiKey("e", "2027-06-01"), NOW)?.level).toBe("later");
    expect(expiryStatus(apiKey("f", "2027-12-28T23:11:52.000Z"), NOW)?.level).toBe("later");
    expect(expiryStatus(apiKey("g"), NOW)).toBeNull();
    expect(expiryStatus(apiKey("h", "not a date"), NOW)).toBeNull();
    expect(expiryStatus({ v: 1, type: "note", title: "n", favorite: false, archived: false }, NOW)).toBeNull();
  });
});

describe("sorting", () => {
  const items = [
    item("1", apiKey("Charlie", "2027-03-01"), "2026-03-01T00:00:00Z"),
    item("2", apiKey("alpha"), "2026-05-01T00:00:00Z"),
    item("3", apiKey("Bravo", "2026-12-01"), "2026-01-01T00:00:00Z"),
    item("4", null, "2026-09-01T00:00:00Z")
  ];
  const order = (sort: "name" | "changed" | "expiry") => filterItems(items, "all", "", sort).map((entry) => entry.id);

  it("sorts by name, most recently changed, or soonest expiry, with unreadable items last", () => {
    expect(order("name")).toEqual(["2", "3", "1", "4"]);
    expect(order("changed")).toEqual(["2", "1", "3", "4"]);
    expect(order("expiry")).toEqual(["3", "1", "2", "4"]);
  });
});
