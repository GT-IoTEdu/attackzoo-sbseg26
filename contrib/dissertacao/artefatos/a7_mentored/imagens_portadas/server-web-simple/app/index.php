<?php
// Alvo web mínimo para exercícios de portabilidade no MENTORED Testbed.
// Objetivo: responder a requisições web (benignas e de ataque leve) e permitir
// correlação em PCAP. NÃO é uma aplicação vulnerável real (ao contrário do DVWA
// usado no attackzoo); é apenas um alvo HTTP de demonstração.
header('X-Served-By: mentored-web-target');
$path = htmlspecialchars($_SERVER['REQUEST_URI'] ?? '/', ENT_QUOTES);
$host = gethostname();
?>
<!doctype html>
<html lang="pt-br">
<head><meta charset="utf-8"><title>MENTORED Web Target</title></head>
<body>
  <h1>MENTORED Web Target</h1>
  <p>Host: <?php echo htmlspecialchars($host, ENT_QUOTES); ?></p>
  <p>Requisição: <?php echo $path; ?></p>
  <p>Hora do servidor: <?php echo date('c'); ?></p>
</body>
</html>
