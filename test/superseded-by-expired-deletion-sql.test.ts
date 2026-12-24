import { describe, expect, it } from "vitest";

import { eventsHeldForReview } from "./support/superseded-by-expired-deletion-fixture.ts";

describe("events superseded by an expired deletion", () => {
  it("holds only that person's earlier non-deleted events for review", () => {
    expect(eventsHeldForReview()).toEqual(["claimed", "older"]);
  });

  it.each([
    ["the deletion is recent", { now: 1400 }],
    ["the event is newer than the deletion", { deletedAt: 850 }],
    ["the person was seen again after the deletion", { seenAgain: true }],
  ])("holds nothing when %s", (_label, options) => {
    expect(eventsHeldForReview(options)).toEqual([]);
  });
});
