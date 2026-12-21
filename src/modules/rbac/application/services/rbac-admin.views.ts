export interface RoleView {
  readonly id: string;
  readonly name: string;
  readonly description: string | null;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface PermissionView {
  readonly id: string;
  readonly name: string;
  readonly description: string | null;
  readonly actions: readonly string[];
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface GrantView {
  readonly id: string;
  readonly roleId: string;
  readonly permissionId: string;
  readonly allActions: boolean;
  readonly actions: readonly string[];
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface UserRolesView {
  readonly userId: string;
  readonly roleIds: readonly string[];
}

export function byName<T extends { readonly name: string }>(a: T, b: T) {
  return a.name.localeCompare(b.name);
}
