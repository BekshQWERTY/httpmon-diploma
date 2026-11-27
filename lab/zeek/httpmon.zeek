# Настройки Zeek для HTTP-монитора.
#
# 1. Пишется только http.log: остальные журналы (conn, dns, files, weird…) системе не нужны
#    и только занимают диск.
# 2. http.log ротируется раз в час и при остановке Zeek: файл переименовывается
#    в http.ГГГГ-ММ-ДД-ЧЧ-ММ-СС.log, а не стирается. Загрузчик находит переименованный
#    файл и дочитывает его, поэтому перезапуск Zeek не теряет уже записанные запросы.
# 3. После каждой ротации cleanup.sh сжимает копии старше 48 часов и переносит их в archive/.
#    Журналы не удаляются.

redef Log::default_rotation_interval = 1 hr;
redef Log::default_rotation_postprocessor_cmd = "/scripts/cleanup.sh";

event zeek_init() &priority=-10
	{
	# Сначала собираем идентификаторы, потом выключаем: менять таблицу во время обхода нельзя
	local other: set[Log::ID] = set();
	for ( id in Log::active_streams )
		if ( id != HTTP::LOG )
			add other[id];
	for ( id in other )
		Log::disable_stream(id);
	}
