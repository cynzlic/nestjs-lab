import type { FastifyServerOptions } from 'fastify';

export const FASTIFY_MAX_PARAM_LENGTH = 512;

export const FASTIFY_SERVER_OPTIONS: FastifyServerOptions = {
  routerOptions: { maxParamLength: FASTIFY_MAX_PARAM_LENGTH },
};
