"""Asset reader for Challenge/Onyx IO4 PROM images (io4-segmented and io4-flat).

Reuses the structure-anchored extractors from arcs.py on each CPU monitor
segment (IP19, IP21, IP25), writing per-segment outputs under assets/<segment>/.
Formats follow chips software/firmware/io4/prom-assets.md.
"""
import os
import shutil

from . import AssetError, arcs

MONITOR_SEGMENTS = ('ip19', 'ip21', 'ip25')


def extract(analysis, out):
    """Extract boot wordmarks, tagline, palette, and Fontchar fonts from IO4 segments."""
    stage = os.path.join(out, '.assets-stage')
    shutil.rmtree(stage, ignore_errors=True)
    files = []
    try:
        for seg in analysis.segments:
            if seg.name not in MONITOR_SEGMENTS:
                continue
            prefix = 'assets/%s' % seg.name
            w = arcs.Writer(seg.name, base=seg.load & 0xffffffff if seg.load else 0)
            count, seg_files = arcs.extract_segment(seg, stage, prefix=prefix, writer=w)
            if count > 0:
                files.extend(seg_files)
        if not files:
            raise AssetError('no assets found in IO4 segments')
        shutil.rmtree(os.path.join(out, 'assets'), ignore_errors=True)
        os.replace(os.path.join(stage, 'assets'), os.path.join(out, 'assets'))
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return files
