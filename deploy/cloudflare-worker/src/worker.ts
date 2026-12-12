import {
  classifyUnhandledError,
  handleWorkerRequest,
  safeRouteFromRequestUrl,
  type WorkerEnv,
} from './handler';

export { SessionDurableObject } from './session-do';

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    try {
      return await handleWorkerRequest(request, env);
    } catch (err) {
      console.error(
        JSON.stringify({
          ts: new Date().toISOString(),
          event: 'unhandled_worker_error',
          route: safeRouteFromRequestUrl(request.url),
          errorClass: classifyUnhandledError(err),
        })
      );
      return new Response(
        JSON.stringify({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error.' } }),
        {
          status: 500,
          headers: { 'Content-Type': 'application/json; charset=utf-8' },
        }
      );
    }
  },
};
