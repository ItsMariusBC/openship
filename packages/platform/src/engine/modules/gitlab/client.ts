import { AppError, GITLAB_PROVIDER, gitlabOrigin, type GitRepositoryRef } from "@repo/core";
import type { GitRepositorySummary } from "@repo/contracts";
import { readBoundedResponseText } from "../../lib/bounded-response";

const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

export interface GitLabProject {
  id: number;
  path: string;
  path_with_namespace: string;
  namespace: { full_path: string };
  description: string | null;
  default_branch: string | null;
  visibility: string;
  web_url: string;
  forks_count: number;
  star_count: number;
  created_at: string;
  last_activity_at: string;
}

export function projectPath(ref: GitRepositoryRef) {
  if (
    ref.provider !== GITLAB_PROVIDER.id ||
    !new RegExp(GITLAB_PROVIDER.namespacePattern).test(ref.namespace) ||
    !/^[\w.-]+$/.test(ref.name) ||
    ref.name === "." ||
    ref.name === ".."
  ) {
    throw new AppError("Invalid GitLab project path", 400, "GIT_REPOSITORY_INVALID");
  }
  return ref.namespace + "/" + ref.name;
}

export function segment(value: string) {
  if (!value || value === "." || value === "..") throw new AppError("Invalid GitLab path", 400);
  return encodeURIComponent(value);
}

export const GITLAB_ORIGIN: string = GITLAB_PROVIDER.webBaseUrl;

/** A token and the only GitLab instance it may be sent to. */
export interface GitLabAccess {
  token?: string;
  origin: string;
}

export async function gitlabRequest<T>(
  path: string,
  access: string | GitLabAccess = { origin: GITLAB_ORIGIN },
  params: Record<string, string> = {},
  init: RequestInit = {},
): Promise<T> {
  const { token, origin } =
    typeof access === "string" ? { token: access, origin: GITLAB_ORIGIN } : access;
  const url = new URL(origin + "/api/v4/" + path);
  url.search = new URLSearchParams(params).toString();
  if (origin !== GITLAB_ORIGIN) {
    // A self-managed origin is operator input. Cloud never reaches private addresses;
    // a self-hosted controller may sit on the same network as its GitLab.
    const { env } = await import("../../config/env");
    if (env.CLOUD_MODE) await (await import("../../lib/ssrf-guard")).assertPublicUrl(url.href);
  }
  const response = await fetch(url, {
    ...init,
    redirect: "error",
    signal: init.signal
      ? AbortSignal.any([init.signal, AbortSignal.timeout(20000)])
      : AbortSignal.timeout(20000),
    headers: {
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: "Bearer " + token } : {}),
    },
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new AppError(
      "GitLab request failed (HTTP " + response.status + ")",
      response.status,
      "GITLAB_API_ERROR",
    );
  }
  if (response.status === 204) return undefined as T;
  try {
    return JSON.parse(await readBoundedResponseText(response, MAX_RESPONSE_BYTES, "GitLab response")) as T;
  } catch {
    init.signal?.throwIfAborted();
    throw new AppError(
      "GitLab returned an invalid or oversized response.",
      502,
      "GITLAB_RESPONSE_INVALID",
    );
  }
}

export function isGitLabStatus(error: unknown, ...statuses: number[]) {
  return error instanceof AppError && statuses.includes(error.statusCode);
}

export function isGitLabCredentialError(error: unknown): error is AppError {
  return (
    error instanceof AppError &&
    (isGitLabStatus(error, 401, 403) ||
      error.code === "CONNECTION_RECONNECT_REQUIRED" ||
      error.code === "GITLAB_CLI_UNAVAILABLE")
  );
}

export async function allPages<T>(read: (page: string) => Promise<T[]>): Promise<T[]> {
  const result: T[] = [];
  for (let page = 1; page <= 100; page++) {
    const rows = await read(String(page));
    result.push(...rows);
    if (rows.length < 100) return result;
  }
  throw new AppError(
    "GitLab listing exceeded 10,000 entries. Narrow the repository or group.",
    422,
  );
}

export function verifyGitLabToken(token: string, origin: string = GITLAB_ORIGIN) {
  return gitlabRequest("projects", { token, origin }, { membership: "true", per_page: "1" });
}

export async function gitlabCredentials(org: string, allowHostCli = true) {
  const { listProviderCredentials } = await import("../credentials/credential.service");
  const credentials = await listProviderCredentials(org, GITLAB_PROVIDER.id);
  const tokens: { token: string; origin: string; source: "cli" | "token" }[] = [];
  let failure: unknown;
  for (const row of credentials) {
    // Authorized accounts and the host CLI are GitLab.com identities. Only an access
    // token carries its own instance, and it is never offered to another one.
    const origin =
      row.publicFields.authorization === undefined ? gitlabOrigin(row.selector) : GITLAB_ORIGIN;
    if (!origin) continue;
    try {
      if (row.publicFields.authorization === "host-cli") {
        if (!allowHostCli) continue;
        const { resolveGlabToken } = await import("./cli");
        tokens.push({
          token: await resolveGlabToken(row.secrets.glabUserId),
          origin,
          source: "cli",
        });
      } else if (row.publicFields.authorization === "oauth") {
        const { getConnectionAccess } = await import("../credentials/connection-authorization");
        const { secrets } = await getConnectionAccess(
          org,
          row.id,
          (id): id is "gitlab" => id === "gitlab",
        );
        tokens.push({ token: secrets.apiToken, origin, source: "token" });
      } else if (row.secrets.apiToken) {
        tokens.push({ token: row.secrets.apiToken, origin, source: "token" });
      }
    } catch (error) {
      // diagnostics-ignore: try the other saved accounts, then propagate the failure if none is usable.
      if (!failure || isGitLabCredentialError(failure)) failure = error;
    }
  }
  if (!tokens.length && failure) throw failure;
  return tokens;
}

/**
 * The first connection that can read the project. `origin` pins the instance when the
 * caller already knows it; otherwise every saved connection is tried on its own instance.
 */
export async function projectConnection(
  org: string,
  ref: GitRepositoryRef,
  allowHostCli = true,
  origin?: string,
) {
  const path = "projects/" + segment(projectPath(ref));
  const saved = await gitlabCredentials(org, allowHostCli);
  // A stored URL is not enough to contact a host: only GitLab.com and instances with
  // a saved connection are ever requested, anonymously or not.
  if (origin && origin !== GITLAB_ORIGIN && !saved.some((access) => access.origin === origin))
    throw new AppError(
      "GitLab clone origin does not match a saved connection.",
      400,
      "GIT_CLONE_ORIGIN_INVALID",
    );
  for (const access of saved) {
    if (origin && access.origin !== origin) continue;
    try {
      const project = await gitlabRequest<GitLabProject>(path, access);
      return { token: access.token, origin: access.origin, project };
    } catch (error) {
      if (!isGitLabStatus(error, 401, 403, 404)) throw error;
    }
  }
  const anonymous = origin ?? GITLAB_ORIGIN;
  return {
    token: undefined,
    origin: anonymous,
    project: await gitlabRequest<GitLabProject>(path, { origin: anonymous }),
  };
}

/** The instance a stored clone URL points at, or null when there is no usable URL. */
export function repositoryOrigin(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    return gitlabOrigin(new URL(url).origin);
  } catch {
    // diagnostics-ignore: a legacy or malformed clone URL carries no instance.
    return null;
  }
}

/** Clone URL of a project on the instance that serves it. */
export function gitlabCloneUrl(origin: string, ref: GitRepositoryRef) {
  return origin + "/" + projectPath(ref).split("/").map(segment).join("/") + ".git";
}

export function summary(project: GitLabProject, source: "cli" | "token"): GitRepositorySummary {
  return {
    full_name: project.path_with_namespace,
    name: project.path,
    owner: project.namespace.full_path,
    description: project.description,
    html_url: project.web_url,
    private: project.visibility !== "public",
    visibility: project.visibility,
    default_branch: project.default_branch ?? "",
    language: null,
    size: 0,
    watchers: 0,
    stars: project.star_count,
    forks: project.forks_count,
    license: null,
    created_at: project.created_at,
    updated_at: project.last_activity_at,
    pushed_at: project.last_activity_at,
    source,
  };
}
