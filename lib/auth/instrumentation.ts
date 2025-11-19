import { trace } from "@opentelemetry/api";

const TRACER_NAME = "next-auth";
const DEFAULT_TRACER = trace.getTracer(TRACER_NAME);

interface InstrumentationOptions {
  tracerName?: string;
  tracer?: ReturnType<typeof trace.getTracer>;
}

/**
 * Instruments NextAuth.js functions with OpenTelemetry tracing
 */
export function instrumentNextAuth<T extends { auth: any; signIn: any; signOut: any; handlers: { GET: any; POST: any } }>(
  authInstance: T,
  options: InstrumentationOptions = {}
): T {
  const tracer = options.tracer ?? DEFAULT_TRACER;

  // Instrument auth() function
  const originalAuth = authInstance.auth;
  authInstance.auth = async (...args: Parameters<typeof originalAuth>) => {
    return tracer.startActiveSpan("auth.api.get_session", async (span) => {
      try {
        const session = await originalAuth(...args);

        if (session?.user) {
          span.setAttribute("auth.operation", "get_session");
          span.setAttribute("auth.success", true);
          span.setAttribute("user.id", session.user.id ?? "");
          span.setAttribute("user.email", session.user.email ?? "");
          if (session.user.type) {
            span.setAttribute("user.type", session.user.type);
          }
        } else {
          span.setAttribute("auth.operation", "get_session");
          span.setAttribute("auth.success", false);
        }

        return session;
      } catch (error) {
        span.setAttribute("auth.operation", "get_session");
        span.setAttribute("auth.success", false);
        span.setAttribute("auth.error", error instanceof Error ? error.message : String(error));
        throw error;
      } finally {
        span.end();
      }
    });
  };

  // Instrument signIn() function
  const originalSignIn = authInstance.signIn;
  authInstance.signIn = async (
    provider?: string,
    options?: Parameters<typeof originalSignIn>[1]
  ) => {
    const spanName = provider === "guest" 
      ? "auth.http.signin.guest"
      : provider === "credentials"
      ? "auth.http.signin.email"
      : `auth.http.signin.${provider ?? "unknown"}`;

    return tracer.startActiveSpan(spanName, async (span) => {
      try {
        span.setAttribute("auth.operation", "signin");
        span.setAttribute("auth.method", provider === "guest" ? "guest" : provider === "credentials" ? "email" : "oauth");
        if (provider && provider !== "credentials" && provider !== "guest") {
          span.setAttribute("auth.provider", provider);
        }

        // Extract email from options if available
        if (options && typeof options === "object" && "email" in options) {
          span.setAttribute("user.email", String(options.email));
        }

        const result = await originalSignIn(provider, options);

        span.setAttribute("auth.success", true);
        
        // Try to extract user info from result if available
        if (result && typeof result === "object" && "user" in result) {
          const user = (result as any).user;
          if (user?.id) {
            span.setAttribute("user.id", user.id);
          }
          if (user?.email) {
            span.setAttribute("user.email", user.email);
          }
        }

        return result;
      } catch (error) {
        span.setAttribute("auth.success", false);
        span.setAttribute("auth.error", error instanceof Error ? error.message : String(error));
        throw error;
      } finally {
        span.end();
      }
    });
  };

  // Instrument signOut() function
  const originalSignOut = authInstance.signOut;
  authInstance.signOut = async (options?: Parameters<typeof originalSignOut>[0]) => {
    return tracer.startActiveSpan("auth.http.signout", async (span) => {
      try {
        span.setAttribute("auth.operation", "signout");
        
        const result = await originalSignOut(options);
        
        span.setAttribute("auth.success", true);
        return result;
      } catch (error) {
        span.setAttribute("auth.success", false);
        span.setAttribute("auth.error", error instanceof Error ? error.message : String(error));
        throw error;
      } finally {
        span.end();
      }
    });
  };

  // Instrument GET handler
  const originalGet = authInstance.handlers.GET;
  authInstance.handlers.GET = async (...args: Parameters<typeof originalGet>) => {
    const [request] = args;
    const url = request instanceof Request ? new URL(request.url) : null;
    const pathname = url?.pathname ?? "";

    // Determine operation from pathname
    let operation = "unknown";
    let spanName = "auth.http.unknown";

    if (pathname.includes("/signin")) {
      operation = "signin";
      spanName = "auth.http.signin";
    } else if (pathname.includes("/signout")) {
      operation = "signout";
      spanName = "auth.http.signout";
    } else if (pathname.includes("/session")) {
      operation = "get_session";
      spanName = "auth.http.get_session";
    } else if (pathname.includes("/callback")) {
      operation = "oauth_callback";
      const provider = pathname.split("/").pop() ?? "unknown";
      spanName = `auth.http.oauth.callback.${provider}`;
    } else if (pathname.includes("/providers")) {
      operation = "list_providers";
      spanName = "auth.http.list_providers";
    }

    return tracer.startActiveSpan(spanName, async (span) => {
      try {
        span.setAttribute("auth.operation", operation);
        if (operation === "oauth_callback" && pathname) {
          const provider = pathname.split("/").pop() ?? "unknown";
          span.setAttribute("auth.provider", provider);
          span.setAttribute("auth.method", "oauth");
        }

        const result = await originalGet(...args);

        span.setAttribute("auth.success", true);
        return result;
      } catch (error) {
        span.setAttribute("auth.success", false);
        span.setAttribute("auth.error", error instanceof Error ? error.message : String(error));
        throw error;
      } finally {
        span.end();
      }
    });
  };

  // Instrument POST handler
  const originalPost = authInstance.handlers.POST;
  authInstance.handlers.POST = async (...args: Parameters<typeof originalPost>) => {
    const [request] = args;
    const url = request instanceof Request ? new URL(request.url) : null;
    const pathname = url?.pathname ?? "";

    // Try to determine operation from request body
    let operation = "unknown";
    let spanName = "auth.http.unknown";

    if (pathname.includes("/signin")) {
      operation = "signin";
      spanName = "auth.http.signin.email";
    } else if (pathname.includes("/signout")) {
      operation = "signout";
      spanName = "auth.http.signout";
    } else if (pathname.includes("/signup") || pathname.includes("/register")) {
      operation = "signup";
      spanName = "auth.http.signup.email";
    } else if (pathname.includes("/callback")) {
      operation = "oauth_callback";
      const provider = pathname.split("/").pop() ?? "unknown";
      spanName = `auth.http.oauth.callback.${provider}`;
    }

    return tracer.startActiveSpan(spanName, async (span) => {
      try {
        span.setAttribute("auth.operation", operation);
        
        if (operation === "oauth_callback" && pathname) {
          const provider = pathname.split("/").pop() ?? "unknown";
          span.setAttribute("auth.provider", provider);
          span.setAttribute("auth.method", "oauth");
        } else if (operation === "signin" || operation === "signup") {
          span.setAttribute("auth.method", "email");
        }

        const result = await originalPost(...args);

        span.setAttribute("auth.success", true);
        return result;
      } catch (error) {
        span.setAttribute("auth.success", false);
        span.setAttribute("auth.error", error instanceof Error ? error.message : String(error));
        throw error;
      } finally {
        span.end();
      }
    });
  };

  return authInstance;
}

/**
 * Instruments NextAuth authorize callback with OpenTelemetry tracing
 */
export function instrumentAuthorizeCallback(
  originalAuthorize: (credentials: any) => Promise<any>,
  providerId: string
) {
  const tracer = trace.getTracer(TRACER_NAME);
  const spanName = providerId === "guest" 
    ? "auth.http.signin.guest"
    : "auth.http.signin.email";

  return async (credentials: any) => {
    return tracer.startActiveSpan(spanName, async (span) => {
      try {
        span.setAttribute("auth.operation", "signin");
        span.setAttribute("auth.method", providerId === "guest" ? "guest" : "email");
        
        if (credentials?.email) {
          span.setAttribute("user.email", credentials.email);
        }

        const user = await originalAuthorize(credentials);

        if (user) {
          span.setAttribute("auth.success", true);
          if (user.id) {
            span.setAttribute("user.id", user.id);
          }
          if (user.email) {
            span.setAttribute("user.email", user.email);
          }
          if (user.type) {
            span.setAttribute("user.type", user.type);
          }
        } else {
          span.setAttribute("auth.success", false);
          span.setAttribute("auth.error", "Invalid credentials");
        }

        return user;
      } catch (error) {
        span.setAttribute("auth.success", false);
        span.setAttribute("auth.error", error instanceof Error ? error.message : String(error));
        throw error;
      } finally {
        span.end();
      }
    });
  };
}

/**
 * Instruments NextAuth JWT callback with OpenTelemetry tracing
 */
export function instrumentJWTCallback(
  originalCallback: (params: { token: any; user?: any }) => any
) {
  const tracer = trace.getTracer(TRACER_NAME);

  return async (params: { token: any; user?: any }) => {
    return tracer.startActiveSpan("auth.callback.jwt", async (span) => {
      try {
        span.setAttribute("auth.operation", "jwt_callback");
        
        if (params.user?.id) {
          span.setAttribute("user.id", params.user.id);
        }
        if (params.user?.email) {
          span.setAttribute("user.email", params.user.email);
        }
        if (params.token?.id) {
          span.setAttribute("user.id", params.token.id);
        }

        const result = await Promise.resolve(originalCallback(params));

        span.setAttribute("auth.success", true);
        return result;
      } catch (error) {
        span.setAttribute("auth.success", false);
        span.setAttribute("auth.error", error instanceof Error ? error.message : String(error));
        throw error;
      } finally {
        span.end();
      }
    });
  };
}

/**
 * Instruments NextAuth session callback with OpenTelemetry tracing
 */
export function instrumentSessionCallback(
  originalCallback: (params: { session: any; token: any }) => any
) {
  const tracer = trace.getTracer(TRACER_NAME);

  return async (params: { session: any; token: any }) => {
    return tracer.startActiveSpan("auth.callback.session", async (span) => {
      try {
        span.setAttribute("auth.operation", "session_callback");
        
        if (params.token?.id) {
          span.setAttribute("user.id", params.token.id);
        }
        if (params.session?.user?.id) {
          span.setAttribute("user.id", params.session.user.id);
        }
        if (params.session?.user?.email) {
          span.setAttribute("user.email", params.session.user.email);
        }

        const result = await Promise.resolve(originalCallback(params));

        span.setAttribute("auth.success", true);
        return result;
      } catch (error) {
        span.setAttribute("auth.success", false);
        span.setAttribute("auth.error", error instanceof Error ? error.message : String(error));
        throw error;
      } finally {
        span.end();
      }
    });
  };
}

