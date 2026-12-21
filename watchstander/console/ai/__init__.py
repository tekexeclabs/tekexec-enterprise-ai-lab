"""KNOW-08 / AI-01..03: the only place where Watchstander calls a language model.

Called from console.know.explain only. Answers are validated against the evidence before they
are shown, and they never change a score, a band or a device (CLAUDE.md rule 4).
"""
