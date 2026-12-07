// Корінь проєкту - найближча тека з package.json. Так шляхи до topology.json, .env,
// pki/, downloads/ і logs/ однакові і для джерел, і для скомпільованого коду в dist/
import fs from 'node:fs';
import path from 'node:path';

function findRoot(start: string): string {
    let dir = start;
    while (!fs.existsSync(path.join(dir, 'package.json'))) {
        const parent = path.dirname(dir);
        if (parent === dir) throw new Error(`package.json not found above ${start}`);
        dir = parent;
    }
    return dir;
}

export const ROOT = findRoot(import.meta.dirname);
