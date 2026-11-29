declare module "*.css";
declare module "*.scss";

declare module "seek-bzip" {
    const seekBzip: {
        decode(data: Uint8Array): Uint8Array;
    };

    export default seekBzip;
}

declare module "pdfjs-dist/build/pdf.worker.mjs" {
    const workerSrc: string;
    export default workerSrc;
}

declare module "pdfjs-dist/legacy/build/pdf.worker.mjs" {
    const workerSrc: string;
    export default workerSrc;
}
