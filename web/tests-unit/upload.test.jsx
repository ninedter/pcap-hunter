import { fireEvent, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { buildBootstrap } from "./fixtures/bootstrap.js";
import { fileOf, renderWorkbench } from "./render.jsx";

describe("container path field", () => {
  it("keeps the placeholder short enough for 390 px and gives the example as help text", async () => {
    await renderWorkbench(buildBootstrap());
    const input = screen.getByRole("textbox", { name: "Allowed container capture path" });

    // The old placeholder ran past the field at 390 px ("…container path, e").
    expect(input).toHaveAttribute("placeholder", "Or enter a container path");
    expect(input).toHaveAccessibleDescription("A .pcap or .pcapng file in an allowed data folder, e.g. /data/capture.pcap");
    expect(screen.getByText("A .pcap or .pcapng file in an allowed data folder, e.g. /data/capture.pcap")).toBeVisible();
  });
});

describe("upload validation and limits", () => {
  it("rejects files that break the advertised batch limits and keeps a valid capture ready", async () => {
    const bootstrap = buildBootstrap({
      upload_limits: { maxFiles: 2, maxFileBytes: 2048, maxTotalBytes: 3000 },
    });
    const { user } = await renderWorkbench(bootstrap);
    const input = document.querySelector("input[type=file]");
    const analyze = screen.getByRole("button", { name: "Analyze capture" });

    expect(screen.getByText("Up to 2 files · 2.0 KB each · 2.9 KB total")).toBeVisible();
    expect(analyze).toBeDisabled();

    await user.upload(input, fileOf("sample.pcap", 128));

    expect(screen.getByText("Ready")).toBeVisible();
    expect(screen.getByRole("button", { name: "Analyze capture" })).toBeEnabled();

    // The file input's accept attribute hides notes.txt from the picker. A drop
    // reaches the same validator, which is what rejects the extension.
    const zone = screen.getByRole("button", { name: /Drop PCAP or PCAPNG files here/ });
    fireEvent.drop(zone, {
      dataTransfer: {
        files: [
          fileOf("second.pcap", 128),
          new File(["notes"], "notes.txt"),
          new File([], "empty.pcap"),
          fileOf("huge.pcap", 4096),
          fileOf("third.pcap", 128),
        ],
      },
    });

    expect(screen.getByRole("alert")).toHaveTextContent(
      "4 files were not added: notes.txt (not a .pcap or .pcapng file); empty.pcap (the file is empty); huge.pcap (4.0 KB exceeds the 2.0 KB per-file limit); third.pcap (the batch already holds 2 files).",
    );
    expect(screen.getAllByText("Ready")).toHaveLength(2);
    expect(screen.getByRole("button", { name: "Analyze 2 captures" })).toBeEnabled();
  });

  it("rejects a pair that each fit the per-file cap but together exceed the batch byte cap", async () => {
    const bootstrap = buildBootstrap({
      upload_limits: { maxFiles: 5, maxFileBytes: 2048, maxTotalBytes: 3000 },
    });
    await renderWorkbench(bootstrap);
    const zone = screen.getByRole("button", { name: /Drop PCAP or PCAPNG files here/ });

    fireEvent.drop(zone, {
      dataTransfer: {
        files: [fileOf("first.pcap", 1600), fileOf("second.pcap", 1600)],
      },
    });

    expect(screen.getByRole("alert")).toHaveTextContent(
      "1 file was not added: second.pcap (adding it would exceed the 2.9 KB batch limit).",
    );
    expect(screen.getAllByText("Ready")).toHaveLength(1);
    expect(screen.getByText("first.pcap")).toBeVisible();
    expect(screen.queryByText("second.pcap")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Analyze capture" })).toBeEnabled();
  });
});
