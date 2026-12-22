# Variante sensível (usar com scan_epoch.zeek): 5 portas ou 5 hosts falhos em 5 min, sem supressão.
redef Notice::default_suppression_interval = 0secs;
redef Scan::port_scan_threshold = 5.0;
redef Scan::addr_scan_threshold = 5.0;
