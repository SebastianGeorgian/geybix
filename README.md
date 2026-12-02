# geybix

Collect suspect metadata from a file, for quick incident triage.

`geybix` reads a file **without executing it** and prints one report: filesystem data,
hashes, the metadata embedded in documents, images and executables, and any network or
identity indicators found in the content. Anything that looks suspicious is flagged by
severity and summed into a score and a verdict.

One Python 3 file, standard library only. Linux first (it reads extended attributes and the
file's birth time), but the analysis itself runs anywhere Python does.

```
./geybix suspicious.docm
```

## What it reports

| Section | Details |
|---|---|
| Filesystem | path, size, mode, owner/group, modified/accessed/changed/birth times, extended attributes (including download-origin URLs) |
| Hashes | MD5, SHA-1, SHA-256 (always over the whole file), entropy |
| Name tricks | double extensions, right-to-left override, real type vs. extension |
| Images | JPEG EXIF (camera, dates, **GPS** with a map link), PNG chunks, XMP |
| Documents | PDF (JavaScript, OpenAction, Launch, embedded files), Office OOXML / legacy OLE (macros, remote templates, hidden sheets, author fields, encryption), ODF, RTF |
| Archives | ZIP entries, encrypted entries, path traversal, executables inside |
| Executables | Windows PE, Linux ELF, Windows shortcuts (`.lnk`) |
| Markup | scripts in SVG, HTML smuggling, password forms, auto-redirects, obfuscated JavaScript |
| Indicators | URLs, IPs, e-mail addresses and secrets in the content; flags raw-IP URLs, paste/file-drop/webhook/tunnel services, executable downloads, `file://`/`smb://` links |

Every finding is `HIGH`, `MEDIUM`, `LOW` or `INFO`, and the file gets a verdict from
`NOTHING SUSPICIOUS FOUND` up to `HIGHLY SUSPICIOUS` with a score out of 100.

## Usage

```
geybix FILE [FILE ...]          # one or more files
geybix -r ~/Downloads           # a whole folder
geybix -t -r samples/           # bordered tables + summary table
geybix -q file.pdf              # only findings and verdict
geybix -j file.pdf -o out.json  # JSON for scripts / SIEM
geybix -a file.docx             # also show well-known benign hosts
geybix --max-mb 32 big.iso      # analyse only the first 32 MiB (hashes still cover all of it)
```

Exit status: `0` nothing above LOW, `1` at least one MEDIUM/HIGH finding, `2` error.
That makes it easy to use in scripts.

## Example

[`examples/sample-report.txt`](examples/sample-report.txt) is the full report for the 23
harmless test samples from [deepscan](https://github.com/SebastianGeorgian/deepscan)
(images with hidden data, a PDF with auto-run JavaScript, a macro document, `invoice.pdf.exe`,
a zip-slip archive and so on). An excerpt:

```
-- PDF metadata --------------------------------------------------------
  Author              : Ion Popescu
  Creator             : Microsoft Word
  Active/notable keys : /JS×1, /OpenAction×1, /URI×1
  Incremental updates : 1 (document was modified after first save)

-- Suspicious findings -------------------------------------------------
  [HIGH]   pdf: JavaScript combined with an automatic action (/OpenAction or /AA): code runs on open
  [HIGH]   pdf: hex-obfuscated PDF keywords used to evade scanners: /J#61vaScript

 Verdict : HIGHLY SUSPICIOUS  (score 80/100; 2 high, 0 medium, 0 low, 0 info)
```

## Limits

- Static heuristics only. A clean verdict is not proof that a file is safe, and it does not
  replace antivirus or a sandbox.
- It does not decrypt encrypted documents or archives; it flags that they are encrypted.
- It does not decompile macros; use `olevba` (oletools) for that.

## License

MIT, see [LICENSE](LICENSE).
