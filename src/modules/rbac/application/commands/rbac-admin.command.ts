export interface RbacAdminActor {
  readonly actorUserId: string;
  readonly operation: string;
  readonly requestId: string;
}

export interface SaveRoleCommand {
  readonly name: string;
  readonly description?: string | null;
}

export interface SavePermissionCommand {
  readonly name: string;
  readonly description?: string | null;
  readonly actions: readonly string[];
}

export interface CreateGrantCommand {
  readonly roleId: string;
  readonly permissionId: string;
  readonly actions?: readonly string[];
}

export interface UpdateGrantCommand {
  readonly actions?: readonly string[];
}

export interface ReplaceUserRolesCommand {
  readonly roleIds: readonly string[];
}
