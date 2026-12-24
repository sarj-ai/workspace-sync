import { describe, expect, it } from "vitest";

import { assertRetainedGoogleGitHubOwnership } from "../src/identity-lifecycle/google-directory-identity-history.ts";

const deleted = {
  id: "100",
  primaryEmail: "octocat@company.test",
  deletionTime: "2026-08-19T11:00:00.000Z",
};

describe("ownership of a deleted person's address", () => {
  it("blocks removal when an active person now uses it, even without a recorded GitHub identity", () => {
    const newHire = { id: "200", primaryEmail: "new@company.test" };
    expect(() =>
      assertRetainedGoogleGitHubOwnership(deleted, [
        { ...newHire, aliases: ["Octocat@company.test"] },
      ]),
    ).toThrow("github_deprovision_google_identity_conflict");
    expect(() =>
      assertRetainedGoogleGitHubOwnership(deleted, [newHire]),
    ).not.toThrow();
  });
});
