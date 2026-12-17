// Roles & permissions: role cards, permission catalog editor, and create/delete flows.

import { api, canManage, loadMeta } from "../api.js";
import { icon } from "../icons.js";
import {
  badge,
  confirmDialog,
  emptyState,
  errorState,
  esc,
  loadingBlock,
  openDrawer,
  toast,
} from "../ui.js";

const ROLE_ICONS = ["key", "shield", "layers", "folder", "tag", "compass"];
const ROLE_ICON_MAP = {
  role_data: "database",
  role_finance: "creditCard",
  role_platform: "server",
  role_observer: "eye",
  role_research: "bookOpen",
  role_support: "lifeBuoy",
};

function roleIconName(role, index) {
  const id = String(role.id || "").toLowerCase();
  if (ROLE_ICON_MAP[id]) return ROLE_ICON_MAP[id];
  if (id.includes("data")) return "database";
  if (id.includes("financ") || id.includes("billing")) return "creditCard";
  if (id.includes("platform") || id.includes("ops")) return "server";
  if (id.includes("observe") || id.includes("audit") || id.includes("read")) return "eye";
  if (id.includes("research")) return "bookOpen";
  if (id.includes("support")) return "lifeBuoy";
  return ROLE_ICONS[index % ROLE_ICONS.length];
}

function catalogMap(meta) {
  const map = new Map();
  for (const group of meta.permission_catalog || []) {
    for (const perm of group.permissions || []) {
      map.set(perm.action, { label: perm.label, group: group.group });
    }
  }
  return map;
}

function roleCard(role, index, meta) {
  const manage = canManage();
  const perms = role.permissions || [];
  const map = catalogMap(meta);
  const shown = perms.slice(0, 12);
  const rest = perms.length - shown.length;
  const chips =
    shown.map((perm) => `<code class="perm-chip" title="${esc(map.get(perm)?.label || perm)}">${esc(perm)}</code>`).join("") +
    (rest > 0 ? `<span class="perm-chip">+${rest} more</span>` : "");
  const assigned = Number(role.agent_count || 0);
  const deleteDisabled = assigned > 0;
  return `
    <article class="role-card" data-role-id="${esc(role.id)}">
      <div class="role-card-head">
        <span class="role-icon ri-${index % 6}">${icon(roleIconName(role, index), 18)}</span>
        <div class="role-card-title">
          <h3>
            ${esc(role.name)}
            ${role.builtin ? '<span class="badge badge-neutral">Built-in</span>' : '<span class="badge badge-violet">Custom</span>'}
          </h3>
          <div class="role-usage">${icon("users", 13)} ${assigned ? `Used by ${assigned} agent${assigned === 1 ? "" : "s"}` : "Not assigned yet"}</div>
        </div>
      </div>
      <p class="role-card-desc">${esc(role.description || "No description provided.")}</p>
      <div class="role-perms">${chips || '<span class="muted">No permissions</span>'}</div>
      <div class="role-card-foot">
        <span class="role-perm-count">${perms.length} permission${perms.length === 1 ? "" : "s"}</span>
        <div class="role-card-actions">
          ${
            manage
              ? `<button class="btn btn-secondary btn-sm" type="button" data-role-edit="${esc(role.id)}">${icon("edit", 13)}<span>Edit</span></button>`
              : ""
          }
          ${
            manage && !role.builtin
              ? `<button class="icon-btn" type="button" data-role-delete="${esc(role.id)}" title="${deleteDisabled ? "Unassign this role from agents before deleting" : "Delete role"}" aria-label="Delete role ${esc(role.name)}" ${deleteDisabled ? "disabled" : ""}>${icon("trash", 15)}</button>`
              : ""
          }
        </div>
      </div>
    </article>
  `;
}

export async function render(container, ctx) {
  container.innerHTML = `<div class="page">${loadingBlock("Loading roles…")}</div>`;
  let roles;
  let meta;
  try {
    const [rolesData, metaData] = await Promise.all([api("/api/roles"), loadMeta(true)]);
    roles = rolesData.roles || [];
    meta = metaData;
  } catch (error) {
    if (!ctx.isCurrent()) return;
    container.innerHTML = `<div class="page">${errorState(error, { title: "Could not load roles" })}</div>`;
    return;
  }
  if (!ctx.isCurrent()) return;

  container.innerHTML = `
    <div class="page">
      <div class="page-head">
        <div class="page-head-copy">
          <div class="page-eyebrow">Access model</div>
          <h1 class="page-title">Roles &amp; permissions</h1>
          <p class="page-sub">Roles bundle action-level permissions. Layer guardrail policies, human approvals, and per-agent overrides on top — and remember that anything not granted is denied by default.</p>
        </div>
        <div class="page-actions">
          <button class="btn btn-secondary" type="button" id="roles-refresh">${icon("refresh", 15)}<span>Refresh</span></button>
          ${
            canManage()
              ? `<button class="btn btn-primary" type="button" id="new-role-btn">${icon("plus", 15)}<span>New role</span></button>`
              : ""
          }
        </div>
      </div>

      <div class="info-strip">
        ${icon("layers", 16)}
        <span>Effective access is computed per request:</span>
        <code>roles + direct grants − direct denies</code>
        <span>→ then guardrails run:</span>
        <code>deny › require approval › allow › default deny</code>
      </div>

      ${
        roles.length
          ? `<div class="roles-grid">${roles.map((role, index) => roleCard(role, index, meta)).join("")}</div>`
          : `<div class="card">${emptyState({
              iconName: "key",
              title: "No roles yet",
              text: "Create a role to bundle permissions that agents can be assigned.",
              actionHtml: canManage()
                ? `<button class="btn btn-primary" type="button" data-action="new-role">${icon("plus", 15)} New role</button>`
                : "",
            })}</div>`
      }
    </div>
  `;

  const grid = container.querySelector(".roles-grid");
  const openNew = () => openRoleForm({ role: null, meta, ctx });

  container.querySelector("#new-role-btn")?.addEventListener("click", openNew);
  container.querySelector("#roles-refresh")?.addEventListener("click", () => ctx.reload());

  grid?.addEventListener("click", async (event) => {
    const actionEl = event.target.closest('[data-action="new-role"]');
    if (actionEl) {
      openNew();
      return;
    }
    const editBtn = event.target.closest("[data-role-edit]");
    if (editBtn) {
      const role = roles.find((r) => r.id === editBtn.dataset.roleEdit);
      if (role) openRoleForm({ role, meta, ctx });
      return;
    }
    const deleteBtn = event.target.closest("[data-role-delete]");
    if (deleteBtn) {
      const role = roles.find((r) => r.id === deleteBtn.dataset.roleDelete);
      if (!role || deleteBtn.disabled) return;
      const ok = await confirmDialog({
        title: `Delete role "${role.name}"?`,
        message: "The role will be removed from the workspace. This cannot be undone.",
        confirmLabel: "Delete role",
        danger: true,
        iconName: "trash",
      });
      if (!ok) return;
      try {
        await api(`/api/roles/${encodeURIComponent(role.id)}`, { method: "DELETE" });
        toast("Role deleted", "success", role.name);
        ctx.reload();
      } catch (error) {
        toast(error.message || "Could not delete role", "error");
      }
    }
  });
}

function openRoleForm({ role = null, meta, ctx }) {
  const editing = !!role;
  const builtin = !!role?.builtin;
  const catalog = meta.permission_catalog || [];
  const known = new Set();
  for (const group of catalog) for (const perm of group.permissions || []) known.add(perm.action);
  const initialCustom = (role?.permissions || []).filter((perm) => !known.has(perm));
  let customPerms = new Set(initialCustom);

  const catalogHtml = catalog
    .map(
      (group) => `
        <div class="perm-group">
          <div class="perm-group-title">${esc(group.group)}</div>
          <div class="perm-options">
            ${(group.permissions || [])
              .map(
                (perm) => `
                  <label class="perm-option" title="${esc(perm.label)}">
                    <input type="checkbox" name="permissions" value="${esc(perm.action)}"${(role?.permissions || []).includes(perm.action) ? " checked" : ""}>
                    <code>${esc(perm.action)}</code>
                  </label>
                `
              )
              .join("")}
          </div>
        </div>
      `
    )
    .join("");

  const body = `
    <form id="role-form" autocomplete="off">
      <div class="form-error" id="role-form-error" role="alert"></div>

      <div class="form-section">
        <div class="form-section-head">
          <div class="form-section-title">Role details</div>
          <div class="form-section-desc">Roles describe a job to be done. Keep them focused and assign guardrails separately.</div>
        </div>
        <div class="form-grid">
          <div class="field field-full">
            <label for="role-name">Role name <span class="req">*</span></label>
            <input class="input" id="role-name" type="text" required maxlength="60" placeholder="e.g. Billing Reviewer" value="${esc(role?.name || "")}" ${builtin ? "disabled" : ""} data-autofocus>
            ${builtin ? '<span class="hint">Built-in roles cannot be renamed. You can still edit their description and permissions.</span>' : ""}
          </div>
          <div class="field field-full">
            <label for="role-description">Description</label>
            <textarea class="textarea" id="role-description" maxlength="300" rows="2" placeholder="What kind of work is this role designed for?">${esc(role?.description || "")}</textarea>
          </div>
        </div>
      </div>

      <div class="form-section">
        <div class="form-section-head">
          <div class="form-section-title">Permissions</div>
          <div class="form-section-desc">Select actions this role grants. Use <code class="inline-code">*</code> wildcards only when truly necessary.</div>
        </div>
        <div>${catalogHtml || '<span class="muted">No catalog available.</span>'}</div>

        <div style="margin-top:15px;">
          <div class="perm-group-title">Custom permissions</div>
          <div class="selected-perms" id="custom-perms"></div>
          <div class="custom-perm-row">
            <label class="sr-only" for="custom-perm-input">Custom permission</label>
            <input class="input input-mono" id="custom-perm-input" type="text" placeholder="e.g. billing:approve or reports:*" autocomplete="off" spellcheck="false">
            <button class="btn btn-secondary btn-sm" type="button" id="custom-perm-add">${icon("plus", 13)}<span>Add</span></button>
          </div>
          <span class="hint">For actions outside the catalog. Use <code class="inline-code">resource:action</code> format; <code class="inline-code">*</code> is allowed as a wildcard segment.</span>
        </div>
      </div>
    </form>
  `;

  const footer = `
    <span class="foot-note">${editing ? "Changes apply to assigned agents on their next request." : "Assign the role to agents after creating it."}</span>
    <button class="btn btn-secondary" type="button" data-overlay-close>Cancel</button>
    <button class="btn btn-primary" type="submit" form="role-form" id="role-form-submit">${editing ? "Save role" : "Create role"}</button>
  `;

  openDrawer({
    title: editing ? `Edit ${role.name}` : "New role",
    subtitle: editing ? "Adjust the permissions this role grants." : "Bundle a focused set of permissions that agents can be assigned.",
    body,
    footer,
    size: "lg",
    onMount: (panel, { close }) => {
      const form = panel.querySelector("#role-form");
      const errorBox = panel.querySelector("#role-form-error");
      const submitBtn = panel.querySelector("#role-form-submit");
      const customWrap = panel.querySelector("#custom-perms");
      const customInput = panel.querySelector("#custom-perm-input");

      const showError = (message) => {
        errorBox.innerHTML = `${icon("alertCircle", 15)}<span>${esc(message)}</span>`;
        errorBox.classList.add("show");
        errorBox.scrollIntoView({ block: "nearest", behavior: "smooth" });
      };

      const renderCustom = () => {
        if (!customPerms.size) {
          customWrap.innerHTML = '<span class="hint">Custom actions not in the catalog will appear here.</span>';
          return;
        }
        customWrap.innerHTML = Array.from(customPerms)
          .map(
            (perm) => `
              <span class="selected-perm">
                <code>${esc(perm)}</code>
                <button type="button" data-remove-custom="${esc(perm)}" aria-label="Remove ${esc(perm)}">${icon("x", 12)}</button>
              </span>
            `
          )
          .join("");
      };

      const addCustom = () => {
        errorBox.classList.remove("show");
        const value = customInput.value.trim().toLowerCase();
        if (!value) return;
        const valid = value === "*" || /^[a-z0-9_.*-]+(?::[a-z0-9_.*-]+)+$/.test(value);
        if (!valid) {
          showError("Use resource:action format (for example billing:approve), a wildcard pattern, or *.");
          customInput.focus();
          return;
        }
        if (known.has(value)) {
          const box = Array.from(form.querySelectorAll('input[name="permissions"]')).find((el) => el.value === value);
          if (box) box.checked = true;
          toast(`${value} selected from the catalog`, "info");
        } else {
          customPerms.add(value);
          renderCustom();
        }
        customInput.value = "";
        customInput.focus();
      };

      panel.querySelector("#custom-perm-add").addEventListener("click", addCustom);
      customInput.addEventListener("keydown", (event) => {
        if (event.key === "Enter") {
          event.preventDefault();
          addCustom();
        }
      });
      customWrap.addEventListener("click", (event) => {
        const remove = event.target.closest("[data-remove-custom]");
        if (!remove) return;
        customPerms.delete(remove.dataset.removeCustom);
        renderCustom();
      });

      renderCustom();

      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        errorBox.classList.remove("show");
        const name = panel.querySelector("#role-name").value.trim();
        const description = panel.querySelector("#role-description").value.trim();
        const catalogSelected = Array.from(form.querySelectorAll('input[name="permissions"]:checked')).map((el) => el.value);
        const permissions = Array.from(new Set([...catalogSelected, ...customPerms]));

        if (!name) {
          showError("Give the role a name.");
          return;
        }
        if (!permissions.length) {
          showError("Select or add at least one permission.");
          return;
        }

        submitBtn.disabled = true;
        submitBtn.innerHTML = `<span class="spinner" style="border-color:rgba(255,255,255,.35);border-top-color:#fff;"></span><span>Saving…</span>`;
        try {
          if (editing) {
            const payload = { description, permissions };
            if (!builtin) payload.name = name;
            await api(`/api/roles/${encodeURIComponent(role.id)}`, { method: "PATCH", body: payload });
            toast("Role updated", "success", name);
          } else {
            await api("/api/roles", { method: "POST", body: { name, description, permissions } });
            toast("Role created", "success", name);
          }
          close("saved");
          ctx?.reload?.();
        } catch (error) {
          showError(error.message || "Could not save role.");
          submitBtn.disabled = false;
          submitBtn.innerHTML = editing ? "Save role" : "Create role";
        }
      });
    },
  });
}
