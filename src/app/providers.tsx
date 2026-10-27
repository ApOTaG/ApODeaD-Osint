// @part W07 Design system, landing, scope gate, shell | author: writer-07
"use client";
import * as React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { LazyMotion, MotionConfig } from "framer-motion";
import { TooltipProvider } from "@/components/ui/tooltip";
import { applyWebpackNonce } from "@/lib/nonce-client";

function makeQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: { staleTime: 15_000, retry: 1, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  });
}

/** Animation features load after first paint so the landing route ships only the tiny `m` runtime up front. */
const loadMotionFeatures = () => import("framer-motion").then((mod) => mod.domAnimation);

export function Providers({ children, nonce }: { children: React.ReactNode; nonce?: string | null }) {
  const [queryClient] = React.useState(makeQueryClient);
  // Radix dialogs inject a scroll-lock <style> at runtime; under the strict CSP it only applies with the request nonce.
  React.useEffect(() => applyWebpackNonce(nonce), [nonce]);
  return (
    <QueryClientProvider client={queryClient}>
      {/* reducedMotion="user" makes every transform animation honour prefers-reduced-motion. */}
      <MotionConfig reducedMotion="user">
        <LazyMotion features={loadMotionFeatures}>
          <TooltipProvider delayDuration={250}>{children}</TooltipProvider>
        </LazyMotion>
      </MotionConfig>
    </QueryClientProvider>
  );
}
