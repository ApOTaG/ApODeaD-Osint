// @part W08 Graph view | author: writer-08
// The package ships no typings for its low-level iteration entry point (a flat-matrix, graph-free API).
declare module "graphology-layout-forceatlas2/iterate" {
  export interface ForceAtlas2IterateOptions {
    linLogMode: boolean;
    outboundAttractionDistribution: boolean;
    adjustSizes: boolean;
    edgeWeightInfluence: number;
    scalingRatio: number;
    strongGravityMode: boolean;
    gravity: number;
    slowDown: number;
    barnesHutOptimize: boolean;
    barnesHutTheta: number;
  }
  const iterate: (
    options: ForceAtlas2IterateOptions,
    nodeMatrix: Float32Array,
    edgeMatrix: Float32Array,
  ) => object;
  export default iterate;
}
