// Опис мережі з topology.json: маршрутизатори, канали, сервери, клієнти, параметри радіоканалу
import fs from 'node:fs';
import path from 'node:path';

const topology = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, '..', 'topology.json'), 'utf8'));

export default topology;
