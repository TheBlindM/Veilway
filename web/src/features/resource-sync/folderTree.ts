interface Folder {
  id: string
  name: string
  path?: string
  parent_id: string | null
  disabled?: boolean
}

export interface FolderNode extends Folder {
  path: string
  children: FolderNode[]
}

// Share the catalog across mapping rows. Paths are display labels, never identities.
export function buildFolderTree(folders: Folder[]) {
  const byId = new Map<string, FolderNode>()
  for (const folder of folders) {
    byId.set(folder.id, { ...folder, path: folder.path || folder.name, children: [] })
  }
  const roots: FolderNode[] = []
  for (const node of byId.values()) {
    const parent = node.parent_id === null ? undefined : byId.get(node.parent_id)
    if (parent) parent.children.push(node)
    else roots.push(node)
  }
  return { byId, roots }
}

export type FolderTree = ReturnType<typeof buildFolderTree>

export function folderRows(tree: FolderTree, term: string, collapsed: Set<string>) {
  const matches = new Set<string>()
  const visible = new Set<string>()
  if (term) {
    for (const node of tree.byId.values()) {
      if (!node.path.toLocaleLowerCase().includes(term)) continue
      matches.add(node.id)
      let current: FolderNode | undefined = node
      while (current && !visible.has(current.id)) {
        visible.add(current.id)
        current = current.parent_id === null ? undefined : tree.byId.get(current.parent_id)
      }
    }
  }

  const rows: {
    node: FolderNode
    guides: boolean[]
    expanded?: boolean
    match: boolean
    position: number
    siblings: number
  }[] = []
  const filtered = (nodes: FolderNode[]) =>
    term ? nodes.filter((node) => visible.has(node.id)) : nodes
  function visit(nodes: FolderNode[], ancestors: boolean[] = []) {
    nodes.forEach((node, index) => {
      // Each guide continues vertically only when a later sibling follows it.
      const guides = nodes === roots ? [] : [...ancestors, index < nodes.length - 1]
      const children = filtered(node.children)
      const expanded = children.length ? !collapsed.has(node.id) : undefined
      rows.push({
        node,
        guides,
        expanded,
        match: !term || matches.has(node.id),
        position: index + 1,
        siblings: nodes.length,
      })
      if (expanded) visit(children, guides)
    })
  }
  const roots = filtered(tree.roots)
  visit(roots)
  return rows
}
