// @vitest-environment happy-dom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { getCredentialProvider, type CredentialProvider } from "@repo/core";
import { baseDictionary } from "@/i18n";
import { CredentialForm } from "./CredentialForm";

const h = vi.hoisted(() => ({ create: vi.fn(), showToast: vi.fn() }));
vi.mock("@/lib/api/credentials", () => ({ credentialsApi: { create: h.create } }));
vi.mock("@/lib/authorize-connection", () => ({ authorizeConnection: vi.fn() }));
vi.mock("@/components/i18n-provider", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/components/i18n-provider")>()),
  useI18n: () => ({ t: baseDictionary, locale: "en" }),
}));
vi.mock("@/context/ToastContext", () => ({ useToast: () => ({ showToast: h.showToast }) }));

const gitlab = getCredentialProvider("gitlab")!;
let root: Root;
let host: HTMLDivElement;
beforeEach(() => {
  vi.clearAllMocks();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});
afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.unstubAllGlobals();
});

async function render(provider: CredentialProvider) {
  await act(async () =>
    root.render(<CredentialForm provider={provider} onCancel={vi.fn()} onSaved={vi.fn()} />),
  );
}
async function type(input: HTMLInputElement, value: string) {
  const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
  await act(async () => {
    setValue.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}
const urlField = () => host.querySelector<HTMLInputElement>('input[id$="-selector"]');
const tokenLink = () => host.querySelector<HTMLAnchorElement>('a[target="_blank"]')!;

it("saves a GitLab token for a self-managed instance and opens the token page there", async () => {
  h.create.mockResolvedValue({ data: { id: "cred" } });
  await render(gitlab);
  expect(urlField()!.required).toBe(false);
  expect(tokenLink().href).toContain("https://gitlab.com/-/user_settings/personal_access_tokens");

  await type(urlField()!, "gitlab.example.com");
  expect(tokenLink().href).toContain(
    "https://gitlab.example.com/-/user_settings/personal_access_tokens",
  );
  await type(host.querySelector<HTMLInputElement>('input[type="password"]')!, "glpat-test");
  await act(async () => {
    host
      .querySelector("form")!
      .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  });
  expect(h.create).toHaveBeenCalledWith({
    provider: "gitlab",
    name: "GitLab",
    selector: "gitlab.example.com",
    values: { apiToken: "glpat-test" },
  });
});

it("offers the instance address only with an access token", async () => {
  // Browser authorization is a GitLab.com account, so it has no instance to choose.
  await render({ ...gitlab, authorization: { available: true } } as CredentialProvider);
  expect(urlField()).toBeNull();
});
