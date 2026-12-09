import { render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { processLinks } from "../src/features/dashboard/ProcessLinkChart.jsx";
import { ProcessConnections, readSocketLog } from "../src/features/dashboard/ProcessConnections.jsx";

const row = {
  transport: "TCP",
  endpoints: [
    { ip: "192.0.2.1", port: 33 },
    { ip: "192.0.2.2", port: 44 },
  ],
  examples: [{ left: { pid: 12, name: "client" }, right: { pid: 19, name: "server" } }],
};
const sample = (pid, name) => ({ pid, socket: [[name, String(pid), "TCP", "192.0.2.1:33->192.0.2.2:44"]] });

it("binds supplemental socket logs to a proven process on the selected capture", () => {
  expect(readSocketLog({ clients: [sample(12, "client")] }, [row], "left", "digest").size).toBe(1);
  expect(() => readSocketLog({ clients: [sample(12, "client")] }, [row], "right", "digest")).toThrow(/No socket/);
  expect(() => readSocketLog({ capture_sha256: "wrong", clients: [] }, [row], "left", "digest")).toThrow(
    /different capture/,
  );
  expect(() =>
    readSocketLog({ clients: [sample(12, "client"), sample(42, "other")] }, [row], "left", "digest"),
  ).toThrow(/No socket/);
});

it("keeps case captures and comparison requests out of privacy view", () => {
  const fetch = vi.spyOn(globalThis, "fetch");
  try {
    render(<ProcessConnections privateView item={{ id: "secret", analyses: [{ id: "one", name: "private-file" }] }} />);
    expect(screen.queryByText("private-file")).toBeNull();
    expect(screen.getByText(/hidden in privacy view/)).toBeTruthy();
    expect(fetch).not.toHaveBeenCalled();
  } finally {
    fetch.mockRestore();
  }
});

it("counts a socket once for a name pair even when it has several frame examples", () => {
  const first = {
    examples: [
      { left: "reader", right: "server" },
      { left: "reader", right: "server" },
    ],
  };
  const second = { examples: [{ left: "reader", right: "server" }] };
  const other = { examples: [{ left: "server", right: "reader" }] };
  const links = processLinks([first, second, other], (_, ex, side) => ({ name: ex[side], basis: "Capture" }));
  expect(links.map((link) => [link.left, link.right, link.sockets.size])).toEqual([
    ["reader", "server", 2],
    ["server", "reader", 1],
  ]);
});
