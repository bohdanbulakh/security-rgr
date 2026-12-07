// Опис мережі з topology.json: маршрутизатори, канали, сервери, клієнти, параметри радіоканалу
import fs from 'node:fs';
import path from 'node:path';
import type { LinkOptions } from './link.js';
import { ROOT } from './paths.js';

export interface RouterSpec {
    port: number;
}

export interface ServerSpec {
    router: string;
    // Зловмисний сервер: CA йому сертифікат не видає
    rogue?: boolean;
}

export interface ClientSpec {
    router: string;
}

export interface Topology {
    ca: { port: number };
    link: LinkOptions;
    routers: Record<string, RouterSpec>;
    links: [string, string][];
    servers: Record<string, ServerSpec>;
    clients: Record<string, ClientSpec>;
}

const topology: Topology = JSON.parse(fs.readFileSync(path.join(ROOT, 'topology.json'), 'utf8'));

export default topology;
