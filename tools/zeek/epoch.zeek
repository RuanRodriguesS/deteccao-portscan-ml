# Variante corrigida (usar com scan_epoch.zeek): épocas de 5 min de fato e sem supressão de notice.
redef Notice::default_suppression_interval = 0secs;
