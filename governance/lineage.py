"""Metadata-derived dependency graph; explicit edges, no guessed SQL semantics."""
from collections import defaultdict,deque

def graph(records,root=None,max_nodes=5000):
    edges=set()
    for row in records:
        if not isinstance(row,(list,tuple)) or len(row)!=3 or any(not isinstance(v,str) or not v or len(v)>255 for v in row):raise ValueError('Invalid dependency')
        source,target,kind=row
        if kind not in ('view','foreign_key','declared_flow','view_column_reference','foreign_key_column'):raise ValueError('Unsupported dependency kind')
        edges.add((source,target,kind))
        if len(edges)>max_nodes*5:raise ValueError('Graph too large')
    nodes={v for a,b,_ in edges for v in (a,b)}
    if len(nodes)>max_nodes:raise ValueError('Graph too large')
    if root is not None:
        adjacent=defaultdict(set)
        for a,b,_ in edges:adjacent[a].add(b);adjacent[b].add(a)
        seen={root};queue=deque([root])
        while queue:
            for neighbor in adjacent[queue.popleft()]-seen:seen.add(neighbor);queue.append(neighbor)
        nodes &= seen;edges={e for e in edges if e[0] in nodes and e[1] in nodes}
    return {'nodes':sorted(nodes),'edges':[{'source':a,'target':b,'kind':k} for a,b,k in sorted(edges)]}
