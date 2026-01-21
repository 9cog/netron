
const integration = {};

/**
 * DataSource - Unified interface for handling various data input sources
 * Supports file paths, URLs, buffers, streams, and base64 encoded data
 */
integration.DataSource = class {

    constructor(options) {
        this._type = options.type || 'unknown';
        this._identifier = options.identifier || '';
        this._data = options.data || null;
        this._encoding = options.encoding || null;
        this._metadata = options.metadata || {};
    }

    get type() {
        return this._type;
    }

    get identifier() {
        return this._identifier;
    }

    get data() {
        return this._data;
    }

    get encoding() {
        return this._encoding;
    }

    get metadata() {
        return this._metadata;
    }

    static fromBuffer(buffer, identifier) {
        const data = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
        return new integration.DataSource({
            type: 'buffer',
            identifier: identifier || 'buffer',
            data
        });
    }

    static fromBase64(base64String, identifier) {
        const binaryString = atob(base64String);
        const bytes = new Uint8Array(binaryString.length);
        for (let i = 0; i < binaryString.length; i++) {
            bytes[i] = binaryString.charCodeAt(i);
        }
        return new integration.DataSource({
            type: 'base64',
            identifier: identifier || 'base64',
            data: bytes
        });
    }

    static fromHex(hexString, identifier) {
        const bytes = new Uint8Array(hexString.length / 2);
        for (let i = 0; i < hexString.length; i += 2) {
            bytes[i / 2] = parseInt(hexString.substring(i, i + 2), 16);
        }
        return new integration.DataSource({
            type: 'hex',
            identifier: identifier || 'hex',
            data: bytes
        });
    }

    static fromJSON(jsonData, identifier) {
        const jsonString = typeof jsonData === 'string' ? jsonData : JSON.stringify(jsonData);
        const encoder = new TextEncoder();
        return new integration.DataSource({
            type: 'json',
            identifier: identifier || 'data.json',
            data: encoder.encode(jsonString),
            metadata: { parsed: typeof jsonData !== 'string' ? jsonData : null }
        });
    }

    static fromText(text, identifier) {
        const encoder = new TextEncoder();
        return new integration.DataSource({
            type: 'text',
            identifier: identifier || 'data.txt',
            data: encoder.encode(text)
        });
    }

    toBuffer() {
        return this._data;
    }

    toBase64() {
        if (!this._data) {
            return '';
        }
        let binary = '';
        for (let i = 0; i < this._data.length; i++) {
            binary += String.fromCharCode(this._data[i]);
        }
        return btoa(binary);
    }

    toHex() {
        if (!this._data) {
            return '';
        }
        return Array.from(this._data)
            .map((byte) => byte.toString(16).padStart(2, '0'))
            .join('');
    }

    toText() {
        if (!this._data) {
            return '';
        }
        const decoder = new TextDecoder('utf-8');
        return decoder.decode(this._data);
    }

    toJSON() {
        if (this._metadata.parsed) {
            return this._metadata.parsed;
        }
        try {
            return JSON.parse(this.toText());
        } catch {
            return null;
        }
    }

    clone() {
        return new integration.DataSource({
            type: this._type,
            identifier: this._identifier,
            data: this._data ? new Uint8Array(this._data) : null,
            encoding: this._encoding,
            metadata: { ...this._metadata }
        });
    }
};

/**
 * FormatDetector - Detects data format from signatures and content
 */
integration.FormatDetector = class {

    constructor() {
        this._signatures = new Map();
        this._extensions = new Map();
        this._initSignatures();
    }

    _initSignatures() {
        // Magic byte signatures for common formats
        this._signatures.set('onnx', [
            { bytes: [0x08], offset: 0, mask: null, check: (data) => data.length > 2 && data[0] >= 0x08 && data[0] <= 0x18 && data[1] === 0x12 }
        ]);
        this._signatures.set('tflite', [
            { bytes: [0x54, 0x46, 0x4C, 0x33], offset: 4 } // "TFL3" at offset 4
        ]);
        this._signatures.set('pytorch', [
            { bytes: [0x80, 0x02], offset: 0 }, // Pickle protocol 2
            { bytes: [0x80, 0x03], offset: 0 }, // Pickle protocol 3
            { bytes: [0x80, 0x04], offset: 0 }, // Pickle protocol 4
            { bytes: [0x80, 0x05], offset: 0 }, // Pickle protocol 5
            { bytes: [0x50, 0x4B, 0x03, 0x04], offset: 0 } // ZIP archive (for newer PyTorch)
        ]);
        this._signatures.set('zip', [
            { bytes: [0x50, 0x4B, 0x03, 0x04], offset: 0 }
        ]);
        this._signatures.set('tar', [
            { bytes: [0x75, 0x73, 0x74, 0x61, 0x72], offset: 257 } // "ustar"
        ]);
        this._signatures.set('gzip', [
            { bytes: [0x1F, 0x8B], offset: 0 }
        ]);
        this._signatures.set('hdf5', [
            { bytes: [0x89, 0x48, 0x44, 0x46, 0x0D, 0x0A, 0x1A, 0x0A], offset: 0 }
        ]);
        this._signatures.set('safetensors', [
            { bytes: null, offset: 0, check: (data) => {
                if (data.length < 8) {
                    return false;
                }
                const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
                const headerSize = view.getBigUint64(0, true);
                return headerSize > 0 && headerSize < BigInt(100000000);
            }}
        ]);
        this._signatures.set('gguf', [
            { bytes: [0x47, 0x47, 0x55, 0x46], offset: 0 } // "GGUF"
        ]);
        this._signatures.set('mlir', [
            { bytes: [0x4D, 0x4C, 0xEF, 0x52], offset: 0 } // "ML\xEFR"
        ]);
        this._signatures.set('json', [
            { bytes: [0x7B], offset: 0, skipWhitespace: true }, // '{'
            { bytes: [0x5B], offset: 0, skipWhitespace: true }  // '['
        ]);
        this._signatures.set('xml', [
            { bytes: [0x3C, 0x3F, 0x78, 0x6D, 0x6C], offset: 0 } // "<?xml"
        ]);
        this._signatures.set('protobuf', [
            { bytes: [0x0A], offset: 0 } // Common protobuf field tag
        ]);
        this._signatures.set('numpy', [
            { bytes: [0x93, 0x4E, 0x55, 0x4D, 0x50, 0x59], offset: 0 } // "\x93NUMPY"
        ]);
        this._signatures.set('pickle', [
            { bytes: [0x80, 0x02], offset: 0 },
            { bytes: [0x80, 0x03], offset: 0 },
            { bytes: [0x80, 0x04], offset: 0 },
            { bytes: [0x80, 0x05], offset: 0 }
        ]);

        // File extension mappings
        this._extensions.set('.onnx', 'onnx');
        this._extensions.set('.tflite', 'tflite');
        this._extensions.set('.lite', 'tflite');
        this._extensions.set('.pt', 'pytorch');
        this._extensions.set('.pth', 'pytorch');
        this._extensions.set('.pt2', 'pytorch');
        this._extensions.set('.bin', 'binary');
        this._extensions.set('.pb', 'protobuf');
        this._extensions.set('.pbtxt', 'prototext');
        this._extensions.set('.h5', 'hdf5');
        this._extensions.set('.hdf5', 'hdf5');
        this._extensions.set('.keras', 'keras');
        this._extensions.set('.mlmodel', 'coreml');
        this._extensions.set('.caffemodel', 'caffe');
        this._extensions.set('.prototxt', 'prototext');
        this._extensions.set('.json', 'json');
        this._extensions.set('.xml', 'xml');
        this._extensions.set('.safetensors', 'safetensors');
        this._extensions.set('.gguf', 'gguf');
        this._extensions.set('.mlir', 'mlir');
        this._extensions.set('.npy', 'numpy');
        this._extensions.set('.npz', 'numpy');
        this._extensions.set('.pkl', 'pickle');
        this._extensions.set('.pickle', 'pickle');
        this._extensions.set('.joblib', 'joblib');
        this._extensions.set('.zip', 'zip');
        this._extensions.set('.tar', 'tar');
        this._extensions.set('.gz', 'gzip');
        this._extensions.set('.tgz', 'tar.gz');
        this._extensions.set('.param', 'ncnn');
        this._extensions.set('.ncnn', 'ncnn');
        this._extensions.set('.mnn', 'mnn');
        this._extensions.set('.om', 'om');
        this._extensions.set('.rknn', 'rknn');
        this._extensions.set('.dlc', 'dlc');
        this._extensions.set('.cfg', 'darknet');
        this._extensions.set('.weights', 'darknet');
        this._extensions.set('.pdmodel', 'paddle');
        this._extensions.set('.pdparams', 'paddle');
    }

    detect(dataSource) {
        const results = [];
        const data = dataSource.toBuffer();
        const identifier = dataSource.identifier;

        // Detect by extension
        if (identifier) {
            const extension = this._getExtension(identifier);
            if (extension && this._extensions.has(extension)) {
                results.push({
                    format: this._extensions.get(extension),
                    confidence: 0.7,
                    method: 'extension',
                    extension
                });
            }
        }

        // Detect by signature
        if (data && data.length > 0) {
            for (const [format, signatures] of this._signatures) {
                for (const sig of signatures) {
                    if (this._matchSignature(data, sig)) {
                        const existing = results.find((r) => r.format === format);
                        if (existing) {
                            existing.confidence = Math.min(existing.confidence + 0.3, 1.0);
                            existing.method = 'combined';
                        } else {
                            results.push({
                                format,
                                confidence: 0.8,
                                method: 'signature'
                            });
                        }
                        break;
                    }
                }
            }
        }

        // Sort by confidence
        results.sort((a, b) => b.confidence - a.confidence);
        return results;
    }

    _getExtension(filename) {
        const match = filename.match(/(\.[^.]+)$/);
        return match ? match[1].toLowerCase() : null;
    }

    _matchSignature(data, signature) {
        if (signature.check) {
            return signature.check(data);
        }
        if (!signature.bytes) {
            return false;
        }
        let offset = signature.offset || 0;
        if (signature.skipWhitespace) {
            while (offset < data.length && (data[offset] === 0x20 || data[offset] === 0x09 || data[offset] === 0x0A || data[offset] === 0x0D)) {
                offset++;
            }
        }
        if (offset + signature.bytes.length > data.length) {
            return false;
        }
        for (let i = 0; i < signature.bytes.length; i++) {
            const expected = signature.bytes[i];
            const actual = data[offset + i];
            if (signature.mask) {
                if ((actual & signature.mask[i]) !== expected) {
                    return false;
                }
            } else if (actual !== expected) {
                return false;
            }
        }
        return true;
    }
};

/**
 * Transform - Base class for data transformations
 */
integration.Transform = class {

    constructor(name) {
        this._name = name;
    }

    get name() {
        return this._name;
    }

    async apply(dataSource) {
        throw new integration.Error(`Transform '${this._name}' must implement apply method.`);
    }
};

/**
 * DecompressTransform - Decompresses gzip/deflate compressed data
 */
integration.DecompressTransform = class extends integration.Transform {

    constructor() {
        super('decompress');
    }

    async apply(dataSource) {
        const data = dataSource.toBuffer();
        if (data.length < 2) {
            return dataSource;
        }

        // Check for gzip magic bytes
        if (data[0] === 0x1F && data[1] === 0x8B) {
            const decompressed = await this._gunzip(data);
            return integration.DataSource.fromBuffer(
                decompressed,
                this._removeGzipExtension(dataSource.identifier)
            );
        }

        return dataSource;
    }

    async _gunzip(data) {
        if (typeof DecompressionStream !== 'undefined') {
            const stream = new DecompressionStream('gzip');
            const writer = stream.writable.getWriter();
            writer.write(data);
            writer.close();
            const chunks = [];
            const reader = stream.readable.getReader();
            for (;;) {
                const { done, value } = await reader.read();
                if (done) {
                    break;
                }
                chunks.push(value);
            }
            const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
            const result = new Uint8Array(totalLength);
            let offset = 0;
            for (const chunk of chunks) {
                result.set(chunk, offset);
                offset += chunk.length;
            }
            return result;
        }
        throw new integration.Error('Gzip decompression not supported in this environment.');
    }

    _removeGzipExtension(identifier) {
        return identifier.replace(/\.(gz|gzip)$/i, '');
    }
};

/**
 * Base64DecodeTransform - Decodes base64 encoded data
 */
integration.Base64DecodeTransform = class extends integration.Transform {

    constructor() {
        super('base64-decode');
    }

    async apply(dataSource) {
        const text = dataSource.toText().trim();
        if (this._isBase64(text)) {
            return integration.DataSource.fromBase64(text, dataSource.identifier);
        }
        return dataSource;
    }

    _isBase64(text) {
        if (text.length % 4 !== 0) {
            return false;
        }
        return /^[A-Za-z0-9+/]*={0,2}$/.test(text);
    }
};

/**
 * JsonParseTransform - Parses JSON data
 */
integration.JsonParseTransform = class extends integration.Transform {

    constructor() {
        super('json-parse');
    }

    async apply(dataSource) {
        try {
            const json = dataSource.toJSON();
            if (json !== null) {
                return integration.DataSource.fromJSON(json, dataSource.identifier);
            }
        } catch {
            // Not valid JSON
        }
        return dataSource;
    }
};

/**
 * NormalizeTransform - Normalizes data encoding
 */
integration.NormalizeTransform = class extends integration.Transform {

    constructor() {
        super('normalize');
    }

    async apply(dataSource) {
        const data = dataSource.toBuffer();
        if (!data || data.length === 0) {
            return dataSource;
        }

        // Remove UTF-8 BOM if present
        if (data.length >= 3 && data[0] === 0xEF && data[1] === 0xBB && data[2] === 0xBF) {
            return integration.DataSource.fromBuffer(
                data.slice(3),
                dataSource.identifier
            );
        }

        return dataSource;
    }
};

/**
 * Pipeline - Chains multiple transforms together
 */
integration.Pipeline = class {

    constructor() {
        this._transforms = [];
        this._name = 'pipeline';
    }

    get name() {
        return this._name;
    }

    setName(name) {
        this._name = name;
        return this;
    }

    add(transform) {
        if (transform instanceof integration.Transform) {
            this._transforms.push(transform);
        } else if (typeof transform === 'function') {
            this._transforms.push(new integration.FunctionTransform(transform));
        } else {
            throw new integration.Error('Invalid transform type. Expected Transform instance or function.');
        }
        return this;
    }

    async process(dataSource) {
        let current = dataSource;
        for (const transform of this._transforms) {
            current = await transform.apply(current);
        }
        return current;
    }

    static create() {
        return new integration.Pipeline();
    }

    static normalize() {
        return new integration.Pipeline()
            .setName('normalize')
            .add(new integration.NormalizeTransform())
            .add(new integration.DecompressTransform());
    }

    static decode() {
        return new integration.Pipeline()
            .setName('decode')
            .add(new integration.NormalizeTransform())
            .add(new integration.Base64DecodeTransform())
            .add(new integration.DecompressTransform());
    }
};

/**
 * FunctionTransform - Wraps a function as a transform
 */
integration.FunctionTransform = class extends integration.Transform {

    constructor(fn) {
        super('function');
        this._fn = fn;
    }

    async apply(dataSource) {
        return this._fn(dataSource);
    }
};

/**
 * Converter - Converts data between formats
 */
integration.Converter = class {

    constructor() {
        this._converters = new Map();
        this._initConverters();
    }

    _initConverters() {
        // JSON <-> Binary conversions
        this._converters.set('json-to-binary', (dataSource) => {
            const json = dataSource.toJSON();
            const encoder = new TextEncoder();
            return integration.DataSource.fromBuffer(
                encoder.encode(JSON.stringify(json)),
                dataSource.identifier.replace(/\.json$/i, '.bin')
            );
        });

        // Text encoding conversions
        this._converters.set('utf8-to-base64', (dataSource) => {
            return integration.DataSource.fromBuffer(
                dataSource.toBuffer(),
                dataSource.identifier
            );
        });

        // Buffer format conversions
        this._converters.set('hex-to-buffer', (dataSource) => {
            const hex = dataSource.toText().replace(/\s/g, '');
            return integration.DataSource.fromHex(hex, dataSource.identifier);
        });

        this._converters.set('buffer-to-hex', (dataSource) => {
            const hex = dataSource.toHex();
            const encoder = new TextEncoder();
            return integration.DataSource.fromBuffer(
                encoder.encode(hex),
                dataSource.identifier + '.hex'
            );
        });
    }

    convert(dataSource, targetFormat) {
        const key = `${dataSource.type}-to-${targetFormat}`;
        if (!this._converters.has(key)) {
            throw new integration.Error(`No converter available for '${key}'.`);
        }
        return this._converters.get(key)(dataSource);
    }

    register(name, converter) {
        this._converters.set(name, converter);
        return this;
    }

    hasConverter(fromFormat, toFormat) {
        return this._converters.has(`${fromFormat}-to-${toFormat}`);
    }
};

/**
 * DataValidator - Validates data integrity and format
 */
integration.DataValidator = class {

    constructor() {
        this._validators = new Map();
        this._initValidators();
    }

    _initValidators() {
        // JSON validator
        this._validators.set('json', (data) => {
            try {
                const text = new TextDecoder().decode(data);
                JSON.parse(text);
                return { valid: true };
            } catch (error) {
                return { valid: false, error: error.message };
            }
        });

        // Size validators
        this._validators.set('not-empty', (data) => {
            return { valid: data && data.length > 0, error: 'Data is empty' };
        });

        this._validators.set('max-size', (data, maxSize) => {
            return {
                valid: data.length <= maxSize,
                error: `Data exceeds maximum size of ${maxSize} bytes`
            };
        });

        // Signature validators
        this._validators.set('signature', (data, signature, offset = 0) => {
            if (data.length < offset + signature.length) {
                return { valid: false, error: 'Data too short for signature check' };
            }
            for (let i = 0; i < signature.length; i++) {
                if (data[offset + i] !== signature[i]) {
                    return { valid: false, error: 'Signature mismatch' };
                }
            }
            return { valid: true };
        });
    }

    validate(dataSource, rules) {
        const results = [];
        const data = dataSource.toBuffer();

        for (const rule of rules) {
            const validator = this._validators.get(rule.type);
            if (!validator) {
                results.push({ rule: rule.type, valid: false, error: 'Unknown validator' });
                continue;
            }
            const result = validator(data, ...Object.values(rule.params || {}));
            results.push({ rule: rule.type, ...result });
        }

        return {
            valid: results.every((r) => r.valid),
            results
        };
    }

    register(name, validator) {
        this._validators.set(name, validator);
        return this;
    }
};

/**
 * BatchProcessor - Processes multiple data sources
 */
integration.BatchProcessor = class {

    constructor() {
        this._pipeline = null;
        this._detector = new integration.FormatDetector();
        this._concurrency = 4;
    }

    setPipeline(pipeline) {
        this._pipeline = pipeline;
        return this;
    }

    setConcurrency(concurrency) {
        this._concurrency = concurrency;
        return this;
    }

    async process(dataSources) {
        const results = [];
        const chunks = this._chunk(dataSources, this._concurrency);

        for (const chunk of chunks) {
            const chunkResults = await Promise.all(
                chunk.map(async (dataSource) => {
                    try {
                        let processed = dataSource;
                        if (this._pipeline) {
                            processed = await this._pipeline.process(dataSource);
                        }
                        const formats = this._detector.detect(processed);
                        return {
                            source: dataSource.identifier,
                            processed,
                            formats,
                            success: true
                        };
                    } catch (error) {
                        return {
                            source: dataSource.identifier,
                            error: error.message,
                            success: false
                        };
                    }
                })
            );
            results.push(...chunkResults);
        }

        return results;
    }

    _chunk(array, size) {
        const chunks = [];
        for (let i = 0; i < array.length; i += size) {
            chunks.push(array.slice(i, i + size));
        }
        return chunks;
    }
};

/**
 * Integration - Main entry point for the integration utility
 */
integration.Integration = class {

    constructor() {
        this._detector = new integration.FormatDetector();
        this._converter = new integration.Converter();
        this._validator = new integration.DataValidator();
    }

    get detector() {
        return this._detector;
    }

    get converter() {
        return this._converter;
    }

    get validator() {
        return this._validator;
    }

    createSource(data, identifier) {
        if (typeof data === 'string') {
            if (data.startsWith('data:')) {
                return this._fromDataUri(data, identifier);
            }
            if (this._isBase64(data)) {
                return integration.DataSource.fromBase64(data, identifier);
            }
            return integration.DataSource.fromText(data, identifier);
        }
        if (data instanceof Uint8Array || data instanceof ArrayBuffer) {
            return integration.DataSource.fromBuffer(data, identifier);
        }
        if (typeof data === 'object') {
            return integration.DataSource.fromJSON(data, identifier);
        }
        throw new integration.Error('Unsupported data type.');
    }

    _fromDataUri(dataUri, identifier) {
        const match = dataUri.match(/^data:([^;,]+)?(;base64)?,(.*)$/);
        if (!match) {
            throw new integration.Error('Invalid data URI format.');
        }
        const mimeType = match[1] || 'application/octet-stream';
        const isBase64 = !!match[2];
        const data = match[3];

        if (isBase64) {
            return integration.DataSource.fromBase64(data, identifier || mimeType);
        }
        return integration.DataSource.fromText(decodeURIComponent(data), identifier || mimeType);
    }

    _isBase64(text) {
        if (text.length < 4 || text.length % 4 !== 0) {
            return false;
        }
        return /^[A-Za-z0-9+/]*={0,2}$/.test(text);
    }

    detect(dataSource) {
        return this._detector.detect(dataSource);
    }

    validate(dataSource, rules) {
        return this._validator.validate(dataSource, rules);
    }

    convert(dataSource, targetFormat) {
        return this._converter.convert(dataSource, targetFormat);
    }

    createPipeline() {
        return integration.Pipeline.create();
    }

    createBatchProcessor() {
        return new integration.BatchProcessor();
    }

    static create() {
        return new integration.Integration();
    }
};

/**
 * StreamReader - Reads data from various stream sources
 */
integration.StreamReader = class {

    constructor(data) {
        this._buffer = data instanceof Uint8Array ? data : new Uint8Array(data);
        this._position = 0;
        this._view = new DataView(this._buffer.buffer, this._buffer.byteOffset, this._buffer.byteLength);
    }

    get position() {
        return this._position;
    }

    get length() {
        return this._buffer.length;
    }

    get remaining() {
        return this._buffer.length - this._position;
    }

    seek(position) {
        if (position < 0 || position > this._buffer.length) {
            throw new integration.Error(`Invalid seek position: ${position}`);
        }
        this._position = position;
    }

    skip(bytes) {
        this.seek(this._position + bytes);
    }

    read(length) {
        if (this._position + length > this._buffer.length) {
            throw new integration.Error('Read beyond buffer bounds.');
        }
        const result = this._buffer.subarray(this._position, this._position + length);
        this._position += length;
        return result;
    }

    peek(length) {
        if (this._position + length > this._buffer.length) {
            throw new integration.Error('Peek beyond buffer bounds.');
        }
        return this._buffer.subarray(this._position, this._position + length);
    }

    readByte() {
        return this.read(1)[0];
    }

    readInt8() {
        const pos = this._position;
        this.skip(1);
        return this._view.getInt8(pos);
    }

    readUint8() {
        return this.readByte();
    }

    readInt16(littleEndian = true) {
        const pos = this._position;
        this.skip(2);
        return this._view.getInt16(pos, littleEndian);
    }

    readUint16(littleEndian = true) {
        const pos = this._position;
        this.skip(2);
        return this._view.getUint16(pos, littleEndian);
    }

    readInt32(littleEndian = true) {
        const pos = this._position;
        this.skip(4);
        return this._view.getInt32(pos, littleEndian);
    }

    readUint32(littleEndian = true) {
        const pos = this._position;
        this.skip(4);
        return this._view.getUint32(pos, littleEndian);
    }

    readInt64(littleEndian = true) {
        const pos = this._position;
        this.skip(8);
        return this._view.getBigInt64(pos, littleEndian);
    }

    readUint64(littleEndian = true) {
        const pos = this._position;
        this.skip(8);
        return this._view.getBigUint64(pos, littleEndian);
    }

    readFloat32(littleEndian = true) {
        const pos = this._position;
        this.skip(4);
        return this._view.getFloat32(pos, littleEndian);
    }

    readFloat64(littleEndian = true) {
        const pos = this._position;
        this.skip(8);
        return this._view.getFloat64(pos, littleEndian);
    }

    readString(length, encoding = 'utf-8') {
        const bytes = this.read(length);
        const decoder = new TextDecoder(encoding);
        return decoder.decode(bytes);
    }

    readNullTerminatedString(encoding = 'utf-8') {
        const start = this._position;
        while (this._position < this._buffer.length && this._buffer[this._position] !== 0) {
            this._position++;
        }
        const bytes = this._buffer.subarray(start, this._position);
        if (this._position < this._buffer.length) {
            this._position++; // Skip null terminator
        }
        const decoder = new TextDecoder(encoding);
        return decoder.decode(bytes);
    }
};

/**
 * StreamWriter - Writes data to a buffer
 */
integration.StreamWriter = class {

    constructor(initialSize = 1024) {
        this._buffer = new Uint8Array(initialSize);
        this._position = 0;
        this._view = new DataView(this._buffer.buffer);
    }

    get position() {
        return this._position;
    }

    get length() {
        return this._position;
    }

    _ensureCapacity(additional) {
        const required = this._position + additional;
        if (required > this._buffer.length) {
            const newSize = Math.max(this._buffer.length * 2, required);
            const newBuffer = new Uint8Array(newSize);
            newBuffer.set(this._buffer);
            this._buffer = newBuffer;
            this._view = new DataView(this._buffer.buffer);
        }
    }

    write(data) {
        this._ensureCapacity(data.length);
        this._buffer.set(data, this._position);
        this._position += data.length;
    }

    writeByte(value) {
        this._ensureCapacity(1);
        this._buffer[this._position++] = value;
    }

    writeInt8(value) {
        this._ensureCapacity(1);
        this._view.setInt8(this._position++, value);
    }

    writeUint8(value) {
        this.writeByte(value);
    }

    writeInt16(value, littleEndian = true) {
        this._ensureCapacity(2);
        this._view.setInt16(this._position, value, littleEndian);
        this._position += 2;
    }

    writeUint16(value, littleEndian = true) {
        this._ensureCapacity(2);
        this._view.setUint16(this._position, value, littleEndian);
        this._position += 2;
    }

    writeInt32(value, littleEndian = true) {
        this._ensureCapacity(4);
        this._view.setInt32(this._position, value, littleEndian);
        this._position += 4;
    }

    writeUint32(value, littleEndian = true) {
        this._ensureCapacity(4);
        this._view.setUint32(this._position, value, littleEndian);
        this._position += 4;
    }

    writeInt64(value, littleEndian = true) {
        this._ensureCapacity(8);
        this._view.setBigInt64(this._position, BigInt(value), littleEndian);
        this._position += 8;
    }

    writeUint64(value, littleEndian = true) {
        this._ensureCapacity(8);
        this._view.setBigUint64(this._position, BigInt(value), littleEndian);
        this._position += 8;
    }

    writeFloat32(value, littleEndian = true) {
        this._ensureCapacity(4);
        this._view.setFloat32(this._position, value, littleEndian);
        this._position += 4;
    }

    writeFloat64(value, littleEndian = true) {
        this._ensureCapacity(8);
        this._view.setFloat64(this._position, value, littleEndian);
        this._position += 8;
    }

    writeString(text, encoding = 'utf-8') {
        const encoder = new TextEncoder();
        const bytes = encoder.encode(text);
        this.write(bytes);
    }

    writeNullTerminatedString(text, encoding = 'utf-8') {
        this.writeString(text, encoding);
        this.writeByte(0);
    }

    toBuffer() {
        return this._buffer.subarray(0, this._position);
    }

    toDataSource(identifier) {
        return integration.DataSource.fromBuffer(this.toBuffer(), identifier);
    }
};

/**
 * Error class for integration module
 */
integration.Error = class extends Error {

    constructor(message) {
        super(message);
        this.name = 'Integration Error';
    }
};

// Export all classes
export const DataSource = integration.DataSource;
export const FormatDetector = integration.FormatDetector;
export const Transform = integration.Transform;
export const DecompressTransform = integration.DecompressTransform;
export const Base64DecodeTransform = integration.Base64DecodeTransform;
export const JsonParseTransform = integration.JsonParseTransform;
export const NormalizeTransform = integration.NormalizeTransform;
export const FunctionTransform = integration.FunctionTransform;
export const Pipeline = integration.Pipeline;
export const Converter = integration.Converter;
export const DataValidator = integration.DataValidator;
export const BatchProcessor = integration.BatchProcessor;
export const Integration = integration.Integration;
export const StreamReader = integration.StreamReader;
export const StreamWriter = integration.StreamWriter;
