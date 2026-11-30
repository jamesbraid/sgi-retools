# IRIX source in the RE repositories

The IRIX source is public on GitHub. We use it to learn how SGI hardware and
software behave. Every RE repository follows these rules.

1. **Learn facts from it and write them in your own words.** A fact you read
   in the source is graded `established`, with "IRIX source" as its basis.
2. **Use its names.** Register, field, bit, constant, request,
   structure-member, chip and project names from the source are the real names.
   Prefer them to names you coin. Names from the shipped binaries, published
   headers and manuals, and Linux and BSD are fine too.
3. **Never copy the source itself.** No code, no comments, no copied code
   layout, and no source file names or paths, in any page, commit or generated
   file. Installed header names such as `sys/gfx.h` are fine.
4. **Checks.** The publication check refuses copied source text. Source file
   names and paths are not checked automatically yet, so reviewers look for
   them. Nothing polices facts or names.
