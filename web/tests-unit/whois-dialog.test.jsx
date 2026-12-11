import { render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";

import { WhoisDialog } from "../src/features/investigate/WhoisDialog.jsx";

it("keeps registry fields visible when the registrar lookup fails", async () => {
  const lookupWhois = vi.fn().mockResolvedValue({
    record: { registrar: "Example Registrar", creation_date: "1995-08-14", registrar_lookup_status: "failed" },
  });
  render(<WhoisDialog indicator={{ value: "example.com", type: "Domain" }} lookupWhois={lookupWhois} onClose={vi.fn()} />);

  expect(await screen.findByRole("alert")).toHaveTextContent("Registrar lookup failed");
  expect(screen.getByText("Example Registrar")).toBeVisible();
  expect(screen.getByText("1995-08-14")).toBeVisible();
});
