declare module "*.css";
declare module "*.scss";

declare module "seek-bzip" {
    interface SeekBzipOutputStream {
        writeByte(byte: number): void;
        getBuffer?(): Uint8Array;
    }

    const seekBzip: {
        decode(data: Uint8Array, output?: SeekBzipOutputStream | Uint8Array | number, multistream?: boolean): Uint8Array;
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
