// Writes the icons of the UI into app/ui/icons.slint as SVG path data.
//
// The icons come from the package lucide-react (ISC license). Each element of an icon becomes a
// part of one path in the view box of 24 x 24. Slint draws each path with the stroke of the icon.
//
// Usage: `node scripts/slint_icons.mjs DIRECTORY_OF_THE_LUCIDE_ICONS OUTPUT_FILE`.

import {readFileSync, writeFileSync} from 'node:fs'
import {pathToFileURL} from 'node:url'

const [dir, out] = process.argv.slice(2)
if (dir === undefined || out === undefined) {
    throw new Error('usage: node scripts/slint_icons.mjs DIRECTORY_OF_THE_LUCIDE_ICONS OUTPUT_FILE')
}

const names = [
    'archive', 'check', 'chevron-down', 'chevron-left', 'chevron-right', 'circle-alert', 'clock',
    'code-xml', 'copy', 'copy-check', 'ellipsis', 'external-link', 'eye', 'eye-off', 'file-plus', 'folder-open',
    'history', 'info', 'key-round', 'keyboard', 'layers', 'link', 'lock', 'lock-open', 'minus',
    'pencil', 'plus', 'rotate-ccw', 'search', 'settings', 'shield-check', 'square', 'star',
    'sticky-note', 'tag', 'trash-2', 'triangle-alert', 'user', 'wand-sparkles', 'x',
]

const number = (value) => Number(value)
const text = (value) => Number(value.toFixed(4)).toString()

function toPath([tag, a]) {
    switch (tag) {
        case 'path':
            return a.d
        case 'circle': {
            const cx = number(a.cx), cy = number(a.cy), r = number(a.r)
            return `M${text(cx - r)} ${text(cy)}a${text(r)} ${text(r)} 0 1 0 ${text(2 * r)} 0` +
                `a${text(r)} ${text(r)} 0 1 0 ${text(-2 * r)} 0Z`
        }
        case 'ellipse': {
            const cx = number(a.cx), cy = number(a.cy), rx = number(a.rx), ry = number(a.ry)
            return `M${text(cx - rx)} ${text(cy)}a${text(rx)} ${text(ry)} 0 1 0 ${text(2 * rx)} 0` +
                `a${text(rx)} ${text(ry)} 0 1 0 ${text(-2 * rx)} 0Z`
        }
        case 'rect': {
            const x = number(a.x ?? 0), y = number(a.y ?? 0), w = number(a.width), h = number(a.height)
            const rx = Math.min(number(a.rx ?? a.ry ?? 0), w / 2), ry = Math.min(number(a.ry ?? a.rx ?? 0), h / 2)
            if (rx === 0) {
                return `M${text(x)} ${text(y)}h${text(w)}v${text(h)}h${text(-w)}Z`
            }
            return `M${text(x + rx)} ${text(y)}h${text(w - 2 * rx)}a${text(rx)} ${text(ry)} 0 0 1 ${text(rx)} ${text(ry)}` +
                `v${text(h - 2 * ry)}a${text(rx)} ${text(ry)} 0 0 1 ${text(-rx)} ${text(ry)}h${text(-(w - 2 * rx))}` +
                `a${text(rx)} ${text(ry)} 0 0 1 ${text(-rx)} ${text(-ry)}v${text(-(h - 2 * ry))}` +
                `a${text(rx)} ${text(ry)} 0 0 1 ${text(rx)} ${text(-ry)}Z`
        }
        case 'line':
            return `M${a.x1} ${a.y1}L${a.x2} ${a.y2}`
        case 'polyline':
        case 'polygon': {
            const p = a.points.trim().split(/[\s,]+/)
            let d = `M${p[0]} ${p[1]}`
            for (let i = 2; i < p.length; i += 2) {
                d += `L${p[i]} ${p[i + 1]}`
            }
            return tag === 'polygon' ? `${d}Z` : d
        }
        default:
            throw new Error(`unknown element ${tag}`)
    }
}

// A path element can start with a relative move. In a joined path, the move must be absolute,
// and the coordinate pairs after it stay relative lines.
function absoluteStart(part) {
    const trimmed = part.trim()
    if (!trimmed.startsWith('m')) {
        return trimmed
    }
    const value = /^[\s,]*([-+]?(?:\d+\.?\d*|\.\d+)(?:e[-+]?\d+)?)/i
    let rest = trimmed.slice(1)
    const first = value.exec(rest)
    rest = rest.slice(first[0].length)
    const second = value.exec(rest)
    rest = rest.slice(second[0].length)
    const more = value.exec(rest)
    return `M${first[1]} ${second[1]}` + (more ? 'l' : '') + rest
}

let slint = '// The icons of the UI: lucide-react (ISC license) as SVG path data. scripts/slint_icons.mjs\n'
slint += '// writes this file.\n\n'
slint += 'export global Icons {\n'
// Lucide keeps a file for each earlier name of an icon. That file only exports the icon of the
// file with the current name.
async function iconData(name) {
    const file = `${dir}/${name}.mjs`
    const module = await import(pathToFileURL(file).href)
    if (module.__iconData !== undefined) {
        return module.__iconData
    }
    const target = /export \{ default \} from '\.\/([a-z0-9-]+)\.mjs'/.exec(readFileSync(file, 'utf8'))
    if (target === null) {
        throw new Error(`no icon data in ${file}`)
    }
    return iconData(target[1])
}

for (const name of names) {
    const data = await iconData(name)
    const d = data.node.map(toPath).map(absoluteStart).join('')
    slint += `    out property <string> ${name}: "${d}";\n`
}
slint += '}\n'
writeFileSync(out, slint)
console.log(`wrote ${names.length} icons`)
