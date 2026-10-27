// @part W08 Graph view | author: writer-08
import {
  LayoutEngine,
  type LayoutInMessage,
  type LayoutMode,
  type LayoutPositionsMessage,
} from "./layoutEngine";

interface WorkerScope {
  postMessage(message: LayoutPositionsMessage, transfer: Transferable[]): void;
  onmessage: ((event: MessageEvent<LayoutInMessage>) => void) | null;
}

const scope = self as unknown as WorkerScope;
const engine = new LayoutEngine();

const TICK_BUDGET_MS = 10;
const POST_INTERVAL_MS = 33;
/** Each posted result makes Sigma re-run its reducers over every node, so big graphs get fewer updates. */
const POST_INTERVAL_LARGE_MS = 100;
const LARGE_GRAPH_NODES = 2000;

let epoch = 0;
let mode: LayoutMode = "live";
let timer: ReturnType<typeof setTimeout> | null = null;
let lastPost = 0;

function post(settled: boolean): void {
  const positions = engine.positions();
  scope.postMessage({ type: "positions", epoch, positions, settled }, [positions.buffer]);
  lastPost = performance.now();
}

function tick(): void {
  timer = null;
  const settled = engine.run(TICK_BUDGET_MS, () => performance.now());
  if (mode === "live") {
    if (
      settled ||
      performance.now() - lastPost >=
        (engine.nodeCount > LARGE_GRAPH_NODES ? POST_INTERVAL_LARGE_MS : POST_INTERVAL_MS)
    )
      post(settled);
  } else if (settled) {
    post(true); // converge mode reports once, when the layout is final
  }
  if (!settled) timer = setTimeout(tick, 0);
}

scope.onmessage = (event) => {
  const msg = event.data;
  if (msg.type === "stop") {
    if (timer !== null) clearTimeout(timer);
    timer = null;
    return;
  }
  epoch = msg.epoch;
  mode = msg.mode;
  engine.load(msg);
  if (engine.settled) {
    post(true);
    return;
  }
  if (timer === null) timer = setTimeout(tick, 0);
};
