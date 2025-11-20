import { registerOTel } from "@vercel/otel";
import { DrizzleInstrumentation } from "@kubiks/otel-drizzle";
import { NodeTracerProvider } from "@opentelemetry/sdk-trace-node";

export function register() {
  registerOTel({ serviceName: "ai-chatbot" });
  
  // Enhance with Drizzle database query tracing
  if (process.env.OTEL_SDK_DISABLED !== "true") {
    try {
      const drizzleInstrumentation = new DrizzleInstrumentation({
        captureQueryText: true,
        maxQueryTextLength: 1000,
      });
      drizzleInstrumentation.enable();
    } catch (error) {
      console.warn("Failed to enable Drizzle instrumentation:", error);
    }
  }
}
