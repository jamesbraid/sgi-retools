"""Asset extraction for analysed PROM images, dispatched by container format."""


class AssetError(Exception):
    """Raised when an image carries no asset reader or its assets cannot be read."""


def extract(analysis, out):
    """Write the assets of an analysed image under out/assets and return their manifest entries (the schema's asset
    objects, each with its file relative to out, sha256 and source address)."""
    if 'ip32-flash' in analysis.containers:
        from . import ip32
        segment = next((s for s in analysis.segments if s.name == 'firmware'), None)
        if segment is None:
            raise AssetError('the O2 flash has no firmware segment')
        return ip32.extract(segment, out)
    if 'visws-flash' in analysis.containers:
        from . import visws
        segment = next((s for s in analysis.segments if s.name == 'data2'), None)
        if segment is None:
            raise AssetError('the Visual Workstation flash has no data2 segment')
        return visws.extract(segment, out)
    if 'promgen64' in analysis.containers:
        from . import promgen64
        segment = next((s for s in analysis.segments if s.name in ('io6prom', 'ip27prom', 'ip35prom')), None)
        if segment is None:
            raise AssetError('the promgen64 image has no io6prom, ip27prom or ip35prom segment')
        return promgen64.extract(segment, out)
    if 'io4-segmented' in analysis.containers or 'io4-flat' in analysis.containers:
        from . import io4
        return io4.extract(analysis, out)
    if ('raw' in analysis.containers or 'installer' in analysis.containers) and analysis.byte_order == 'big':
        from . import arcs
        return arcs.extract(analysis.segments[0], out)
    raise AssetError('no asset reader for this image container (%s)' % '>'.join(analysis.containers))
