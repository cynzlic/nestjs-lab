import * as Joi from 'joi';
import { RBAC_NAME_PATTERN } from '@/modules/rbac/domain/policies/permission.policy';
import {
  MAX_DESCRIPTION_LENGTH,
  MAX_PERMISSION_ACTIONS,
  RBAC_ID_PATTERN,
} from '@/modules/rbac/domain/policies/rbac-naming.policy';

export const MAX_USER_ROLES = 64;

export interface RoleRequestBody {
  name: string;
  description?: string | null;
}

export interface PermissionRequestBody extends RoleRequestBody {
  actions: string[];
}

export interface CreateGrantRequestBody {
  roleId: string;
  permissionId: string;
  actions?: string[];
}

export interface UpdateGrantRequestBody {
  actions: string[];
}

export interface UserRolesRequestBody {
  roleIds: string[];
}

const name = Joi.string().trim().lowercase().pattern(RBAC_NAME_PATTERN);
const description = Joi.string()
  .trim()
  .max(MAX_DESCRIPTION_LENGTH)
  .allow('', null);
const id = Joi.string().lowercase().pattern(RBAC_ID_PATTERN);
const actions = Joi.array().items(name).max(MAX_PERMISSION_ACTIONS).unique();

export const roleSchema = Joi.object<RoleRequestBody>({
  name: name.required(),
  description: description.optional(),
}).required();

export const permissionSchema = Joi.object<PermissionRequestBody>({
  name: name.required(),
  description: description.optional(),
  actions: actions.min(1).required(),
}).required();

export const createGrantSchema = Joi.object<CreateGrantRequestBody>({
  roleId: id.required(),
  permissionId: id.required(),
  actions: actions.optional(),
}).required();

export const updateGrantSchema = Joi.object<UpdateGrantRequestBody>({
  actions: actions.required(),
}).required();

export const userRolesSchema = Joi.object<UserRolesRequestBody>({
  roleIds: Joi.array().items(id).max(MAX_USER_ROLES).unique().required(),
}).required();
