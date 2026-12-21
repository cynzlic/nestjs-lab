import { ROLES } from '@/modules/rbac/domain/entities/role.entity';

export interface BootstrapPermission {
  readonly name: string;
  readonly description: string;
  readonly actions: readonly string[];
}

export interface BootstrapGrant {
  readonly role: string;
  readonly permission: string;
  readonly actions: readonly string[];
}

export const BOOTSTRAP_ROLES = [
  { name: ROLES.USER, description: 'Default role for active users' },
  { name: ROLES.ADMIN, description: 'Manages RBAC configuration and users' },
] as const;

export const BOOTSTRAP_PERMISSIONS: readonly BootstrapPermission[] = [
  { name: 'rbac', description: 'RBAC administration', actions: ['manage'] },
  {
    name: 'users',
    description: 'User accounts',
    actions: [
      'read',
      'read_any',
      'update',
      'update_any',
      'delete',
      'delete_any',
      'list',
    ],
  },
];

export const BOOTSTRAP_GRANTS: readonly BootstrapGrant[] = [
  {
    role: ROLES.USER,
    permission: 'users',
    actions: ['read', 'update', 'delete'],
  },
  { role: ROLES.ADMIN, permission: 'rbac', actions: ['manage'] },
  { role: ROLES.ADMIN, permission: 'users', actions: [] },
];
