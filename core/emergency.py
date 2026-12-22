"""
Générateur de Fiche de Secours d'Urgence (Emergency Kit) pour PassGuard.
Produit un document HTML complet, autonome et imprimable (format A4 / PDF)
contenant les informations vitales pour restaurer l'accès au coffre-fort
en cas de panne, perte de clé USB ou sinistre.
"""

import base64
from datetime import datetime
import hashlib
import html as html_lib
import os
from typing import Optional


def compute_sha256(filepath: str) -> str:
    """Calcule l'empreinte SHA-256 d'un fichier."""
    if not os.path.exists(filepath):
        return "Non disponible"
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().upper()


def generate_emergency_kit_html(
    vault_path: str,
    keyfile_bytes: Optional[bytes] = None,
    keyfile_path: Optional[str] = None,
) -> str:
    """Génère le contenu HTML complet de la fiche de secours."""
    vault_name = os.path.basename(vault_path)
    vault_abs = os.path.abspath(vault_path)
    gen_date = datetime.now().strftime("%d/%m/%Y à %H:%M")
    vault_hash = compute_sha256(vault_abs)

    # Récupération des octets de la clé
    actual_kf_bytes = keyfile_bytes
    if actual_kf_bytes is None and keyfile_path and os.path.exists(keyfile_path):
        try:
            with open(keyfile_path, "rb") as f:
                actual_kf_bytes = f.read()
        except Exception:
            pass

    has_kf = actual_kf_bytes is not None and len(actual_kf_bytes) > 0

    kf_b64 = ""
    kf_hash = ""
    kf_chunks_html = ""
    restore_cmd = ""

    if has_kf:
        kf_b64 = base64.b64encode(actual_kf_bytes).decode("ascii")
        kf_hash = hashlib.sha256(actual_kf_bytes).hexdigest().upper()
        # Découpage en blocs lisibles de 48 caractères
        chunks = [kf_b64[i : i + 48] for i in range(0, len(kf_b64), 48)]
        kf_chunks_html = "\n".join(
            f'<div class="code-line"><span class="line-no">{idx+1:02d}:</span> <code>{chunk}</code></div>'
            for idx, chunk in enumerate(chunks)
        )
        restore_cmd = f'python -c "import base64; open(\'passguard.key\',\'wb\').write(base64.b64decode(\'{kf_b64}\'))"'

    vault_name_safe = html_lib.escape(vault_name, quote=True)
    vault_abs_safe = html_lib.escape(vault_abs, quote=True)
    gen_date_safe = html_lib.escape(gen_date, quote=True)
    vault_hash_safe = html_lib.escape(vault_hash, quote=True)
    kf_hash_safe = html_lib.escape(kf_hash, quote=True)
    restore_cmd_safe = html_lib.escape(restore_cmd, quote=True)

    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8">
  <title>PassGuard — Fiche de Secours d'Urgence ({vault_name_safe})</title>
  <style>
    @page {{
      size: A4 portrait;
      margin: 15mm 15mm 15mm 15mm;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      color: #1a1a1a;
      background: #fdfdfd;
      margin: 0;
      padding: 20px;
      line-height: 1.4;
      font-size: 13px;
    }}
    .container {{
      max-width: 800px;
      margin: 0 auto;
      border: 1px solid #d0d7de;
      border-radius: 8px;
      padding: 25px 30px;
      background: #ffffff;
      box-shadow: 0 4px 12px rgba(0,0,0,0.05);
    }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 2px solid #0969da;
      padding-bottom: 12px;
      margin-bottom: 20px;
    }}
    .logo {{
      font-size: 22px;
      font-weight: 800;
      color: #0969da;
      letter-spacing: -0.5px;
    }}
    .doc-type {{
      font-size: 13px;
      font-weight: bold;
      color: #cf222e;
      background: #ffebe9;
      padding: 4px 10px;
      border-radius: 20px;
      border: 1px solid #ff8182;
      text-transform: uppercase;
    }}
    .alert-box {{
      background: #fff8c5;
      border: 1px solid #d4a72c;
      border-radius: 6px;
      padding: 10px 14px;
      font-size: 12px;
      margin-bottom: 18px;
      color: #4d2d00;
    }}
    h2 {{
      font-size: 14px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      color: #24292f;
      border-bottom: 1px solid #eaeef2;
      padding-bottom: 4px;
      margin-top: 18px;
      margin-bottom: 10px;
    }}
    .grid {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 12px;
      margin-bottom: 15px;
    }}
    .field {{
      background: #f6f8fa;
      padding: 8px 12px;
      border-radius: 6px;
      border: 1px solid #e1e4e8;
    }}
    .field-label {{
      font-size: 11px;
      color: #57606a;
      font-weight: bold;
      text-transform: uppercase;
      margin-bottom: 2px;
    }}
    .field-value {{
      font-family: Consolas, monospace;
      font-size: 12px;
      word-break: break-all;
      color: #0969da;
    }}
    .key-box {{
      background: #24292f;
      color: #f0f6fc;
      padding: 12px;
      border-radius: 6px;
      font-family: Consolas, monospace;
      font-size: 11px;
      line-height: 1.5;
      margin-bottom: 12px;
    }}
    .code-line {{
      display: flex;
      gap: 10px;
    }}
    .line-no {{
      color: #8b949e;
      user-select: none;
    }}
    .cmd-box {{
      background: #f6f8fa;
      border: 1px solid #d0d7de;
      padding: 8px 10px;
      border-radius: 6px;
      font-family: Consolas, monospace;
      font-size: 11px;
      word-break: break-all;
      color: #1f2328;
    }}
    .handwriting-section {{
      margin-top: 15px;
      border: 1px dashed #d0d7de;
      border-radius: 6px;
      padding: 12px 16px;
      background: #fafbfc;
    }}
    .dotted-line {{
      border-bottom: 1px dotted #8c959f;
      height: 22px;
      margin-bottom: 4px;
    }}
    .no-print {{
      margin-bottom: 15px;
      display: flex;
      gap: 10px;
      justify-content: flex-end;
    }}
    .btn {{
      padding: 8px 16px;
      font-size: 13px;
      font-weight: bold;
      border-radius: 6px;
      cursor: pointer;
      border: 1px solid transparent;
    }}
    .btn-primary {{
      background: #1f883d;
      color: white;
    }}
    .btn-primary:hover {{
      background: #1a7f37;
    }}
    @media print {{
      .no-print {{ display: none !important; }}
      body {{ background: #fff; padding: 0; }}
      .container {{ border: none; box-shadow: none; padding: 0; max-width: 100%; }}
    }}
  </style>
</head>
<body>

  <div class="container">
    <!-- Barre d'actions écran -->
    <div class="no-print">
      <button class="btn btn-primary" onclick="window.print()">🖨️ Imprimer ou Enregistrer en PDF</button>
    </div>

    <!-- En-tête -->
    <div class="header">
      <div class="logo">🛡️ PassGuard <span>Emergency Kit</span></div>
      <div class="doc-type">Fiche de Secours Confidentielle</div>
    </div>

    <!-- Avertissement -->
    <div class="alert-box">
      <strong>⚠️ ATTENTION :</strong> Cette feuille contient les paramètres cryptographiques vitaux de votre coffre-fort. Conservez ce document physique sous pli scellé, dans un coffre ignifugé ou chez une personne de confiance.
    </div>

    <!-- Informations du Coffre -->
    <h2>1. Métadonnées du Coffre</h2>
    <div class="grid">
      <div class="field">
        <div class="field-label">Nom du Coffre</div>
        <div class="field-value">{vault_name_safe}</div>
      </div>
      <div class="field">
        <div class="field-label">Date d'émission</div>
        <div class="field-value">{gen_date_safe}</div>
      </div>
    </div>
    <div class="field" style="margin-bottom: 12px;">
      <div class="field-label">Emplacement du fichier de coffre sur le PC</div>
      <div class="field-value">{vault_abs_safe}</div>
    </div>
    <div class="field" style="margin-bottom: 15px;">
      <div class="field-label">Empreinte SHA-256 du Coffre</div>
      <div class="field-value" style="font-size: 10.5px;">{vault_hash_safe}</div>
    </div>

    <!-- Section Clé USB / Fichier Clé -->
    <h2>2. Clé de Secours Physique (Double Numérique)</h2>
    {"<p style='color: #57606a; font-size: 12px;'>Ce coffre est configuré avec protection par <strong>Clé USB (passguard.key)</strong>. Si la clé USB est perdue ou endommagée, le code Base64 ci-dessous permet de la recréer à l'identique :</p>" if has_kf else "<p style='color: #57606a;'>Ce coffre n'utilise pas de clé USB physique (protégé uniquement par mot de passe maître).</p>"}

    {f'''
    <div class="key-box">
      {kf_chunks_html}
    </div>

    <div class="field" style="margin-bottom: 10px;">
      <div class="field-label">Empreinte SHA-256 de la clé passguard.key</div>
      <div class="field-value" style="font-size: 10.5px;">{kf_hash_safe}</div>
    </div>

    <div style="font-size: 11px; font-weight: bold; color: #57606a; margin-top: 8px; margin-bottom: 4px;">COMMANDE DE RECONSTITUTION RAPIDE (TERMINAL / CMD) :</div>
    <div class="cmd-box">
      {restore_cmd_safe}
    </div>
    ''' if has_kf else ''}

    <!-- Section Manuscrite -->
    <h2>3. Notes & Indices Manuscrits (À remplir au stylo)</h2>
    <div class="handwriting-section">
      <div style="font-weight: bold; font-size: 12px; margin-bottom: 4px; color: #24292f;">
        Indice pour le mot de passe maître (ne notez jamais votre mot de passe en clair !) :
      </div>
      <div class="dotted-line"></div>
      <div class="dotted-line"></div>

      <div style="font-weight: bold; font-size: 12px; margin-top: 12px; margin-bottom: 4px; color: #24292f;">
        Personne de confiance / Bénéficiaire désigné :
      </div>
      <div class="dotted-line"></div>

      <div style="display: flex; justify-content: space-between; margin-top: 15px; font-size: 11px; color: #57606a;">
        <span>Lieu & Date : ___________________________</span>
        <span>Signature du titulaire : ___________________________</span>
      </div>
    </div>

  </div>

</body>
</html>
"""
    return html


def export_emergency_kit_to_file(
    vault_path: str,
    output_html_path: Optional[str] = None,
    keyfile_bytes: Optional[bytes] = None,
    keyfile_path: Optional[str] = None,
) -> str:
    """Génère et sauvegarde la fiche de secours dans un fichier HTML."""
    if not output_html_path:
        vault_dir = os.path.dirname(os.path.abspath(vault_path))
        vault_base = os.path.splitext(os.path.basename(vault_path))[0]
        output_html_path = os.path.join(vault_dir, f"Emergency_Kit_{vault_base}.html")

    html_content = generate_emergency_kit_html(
        vault_path=vault_path,
        keyfile_bytes=keyfile_bytes,
        keyfile_path=keyfile_path,
    )

    with open(output_html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    return output_html_path
