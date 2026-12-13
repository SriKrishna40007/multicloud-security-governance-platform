import yaml
class Loader(yaml.SafeLoader): pass
def _ctor(loader, suffix, node):
    key = "Ref" if suffix == "Ref" else "Fn::" + suffix
    if isinstance(node, yaml.ScalarNode): val = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode): val = loader.construct_sequence(node, deep=True)
    else: val = loader.construct_mapping(node, deep=True)
    return {key: val}
Loader.add_multi_constructor("!", _ctor)
def load(path):
    with open(path) as f: return yaml.load(f, Loader=Loader)
