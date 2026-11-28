package main

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed appcatalog_data.json
var embeddedAppCatalogJSON []byte

var (
	catalogMu      sync.RWMutex
	fullAppCatalog []AppCatalogItem
	appNameIndex   map[int]string
	catalogSource  = "embedded"
	catalogVersion = "23.2.6.15"
	catalogUpdated int64
)

var popularAppIDSet = map[int]bool{
	40931: true, 17455: true, 11381: true, 11271: true, 11280: true, 11275: true,
	9222: true, 9228: true, 9231: true, 25726: true, 15386: true,
	25616: true, 25615: true, 19488: true, 19470: true, 7176: true,
	13320: true, 13321: true, 40415: true, 41206: true, 72688: true,
	6: true, 7: true, 5: true,
}

func init() {
	var items []AppCatalogItem
	if err := json.Unmarshal(embeddedAppCatalogJSON, &items); err == nil && len(items) > 0 {
		setFullAppCatalog(items, "embedded", "23.2.6.15")
	} else {
		setFullAppCatalog(PopularAppCatalog, "fallback", "")
	}
}

func setFullAppCatalog(items []AppCatalogItem, source, version string) {
	idx := make(map[int]string, len(items))
	for _, it := range items {
		idx[it.ID] = it.Name
	}
	catalogMu.Lock()
	fullAppCatalog = items
	appNameIndex = idx
	catalogSource = source
	if version != "" {
		catalogVersion = version
	}
	catalogUpdated = time.Now().Unix()
	catalogMu.Unlock()
}

func GetFullAppCatalogMeta() map[string]interface{} {
	catalogMu.RLock()
	items := make([]AppCatalogItem, len(fullAppCatalog))
	copy(items, fullAppCatalog)
	src := catalogSource
	ver := catalogVersion
	upd := catalogUpdated
	catalogMu.RUnlock()

	catSet := map[string]int{}
	for _, it := range items {
		catSet[it.Category]++
	}
	type catInfo struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	order := []string{"短视频", "视频直播", "社交通讯", "游戏", "电商生活", "出行生活", "音乐音频", "资讯搜索", "学习办公", "工具安全", "金融理财", "基础协议", "其他应用"}
	cats := make([]catInfo, 0, len(catSet))
	seen := map[string]bool{}
	for _, c := range order {
		if n := catSet[c]; n > 0 {
			cats = append(cats, catInfo{Name: c, Count: n})
			seen[c] = true
		}
	}
	for c, n := range catSet {
		if !seen[c] && n > 0 {
			cats = append(cats, catInfo{Name: c, Count: n})
		}
	}
	return map[string]interface{}{
		"ok":         true,
		"total":      len(items),
		"source":     src,
		"version":    ver,
		"updated_at": upd,
		"categories": cats,
		"items":      items,
	}
}

func LookupAppNameByID(id int) string {
	catalogMu.RLock()
	nm, ok := appNameIndex[id]
	catalogMu.RUnlock()
	if ok && nm != "" {
		return nm
	}
	for _, a := range PopularAppCatalog {
		if a.ID == id {
			return a.Name
		}
	}
	return fmt.Sprintf("AppID:%d", id)
}

func classifyAppEntry(aid int, name string) string {
	if aid == 5 || aid == 6 || aid == 7 || aid == 2071 || aid == 3110 || aid == 5153 || aid == 5155 {
		return "基础协议"
	}
	hasAny := func(keys ...string) bool {
		for _, k := range keys {
			if strings.Contains(name, k) {
				return true
			}
		}
		return false
	}
	if aid == 40931 || aid == 17455 || hasAny("抖音", "快手", "火山小视频", "微视", "西瓜视频", "皮皮虾", "短视频") {
		return "短视频"
	}
	if hasAny("视频", "哔哩", "B站", "爱奇艺", "优酷", "芒果", "直播", "斗鱼", "虎牙", "影院", "影视", "放映", "央视", "乐视", "土豆", "企鹅体育") {
		return "视频直播"
	}
	if hasAny("音乐", "K歌", "酷狗", "酷我", "喜马拉雅", "蜻蜓", "荔枝", "网易云", "汽水", "电台", "听书", "音频") {
		return "音乐音频"
	}
	if hasAny("微信", "QQ", "微博", "小红书", "陌陌", "探探", "钉钉", "飞书", "旺旺", "脉脉", "TIM", "贴吧", "豆瓣", "灵魂", "Soul", "语音", "聊天", "交友", "会玩", "桌游", "我是谜", "百变大侦探", "谁是凶手") {
		return "社交通讯"
	}
	if hasAny("携程", "去哪儿", "同程", "飞猪", "12306", "高铁", "火车", "航空", "航旅", "滴滴", "打车", "出行", "单车", "汽车", "驾考", "天气", "医保", "政务", "快递", "菜鸟", "顺丰", "地图", "导航", "公交", "地铁", "途虎") {
		return "出行生活"
	}
	if hasAny("淘宝", "京东", "拼多多", "美团", "饿了么", "唯品会", "闲鱼", "得物", "苏宁", "当当", "聚划算", "糯米", "美逛", "交易猫", "买菜", "生鲜", "购物", "商城", "点评", "贝壳", "链家", "58同城", "赶集", "货拉拉", "运满满", "转转", "蘑菇街", "考拉") {
		return "电商生活"
	}
	if hasAny("荣耀", "和平", "吃鸡", "英雄联盟", "穿越火线", "地下城", "梦幻", "原神", "三国", "开心消消乐", "部落冲突", "跑酷", "使命召唤", "暗黑", "泰拉瑞亚", "洞窟", "逍遥", "剑网", "帝国", "诺亚", "枪火", "消一消", "游戏", "棋牌", "麻将", "斗地主", "狼人杀", "冒险", "传说", "战记", "王者", "球球", "迷你世界", "我的世界", "荒野", "第五人格", "明日", "崩坏", "阴阳师", "火影", "皇室", "绝地", "魔兽", "炉石", "守望", "逆水寒", "天涯明月刀", "光遇", "蛋仔", "金铲铲", "人类跌落", "部落与弯刀") {
		return "游戏"
	}
	if hasAny("新闻", "头条", "知乎", "百科", "阅读", "小说", "书城", "漫画", "看点", "资讯", "财经", "雪球", "同花顺", "东方财富", "虎扑", "懂球帝", "百度") {
		return "资讯搜索"
	}
	if hasAny("银行", "金融", "钱包", "支付", "证券", "基金", "保险", "借贷", "花呗", "财付通", "云闪付", "拉卡拉") {
		return "金融理财"
	}
	if hasAny("词典", "词霸", "英语", "学习", "作业", "教育", "大学", "MOOC", "课堂", "猿辅导", "学而思", "百词斩", "扇贝", "考试", "题库", "读书", "知网", "邮箱", "网盘", "微盘", "云盘", "文档", "WPS", "Office", "招聘", "BOSS", "拉勾", "前程", "智联", "会议", "Zoom") {
		return "学习办公"
	}
	if hasAny("安全", "卫士", "杀毒", "管家", "输入法", "WiFi", "浏览器", "迅雷", "下载", "相机", "美图", "路由器", "摄像头", "智能家居", "米家", "同步", "清理", "手机", "工具", "Keep", "运动", "健康") {
		return "工具安全"
	}
	switch aid >> 10 {
	case 0, 2:
		return "基础协议"
	case 3, 5, 7, 35:
		return "工具安全"
	case 9:
		return "社交通讯"
	case 11:
		return "视频直播"
	case 13:
		return "音乐音频"
	case 15:
		return "资讯搜索"
	case 17, 19, 25:
		return "电商生活"
	case 21, 23, 31:
		return "学习办公"
	case 27, 29:
		return "出行生活"
	case 33:
		return "金融理财"
	case 39, 70, 71:
		return "游戏"
	default:
		return "其他应用"
	}
}

// DecryptM01Sig decrypts & decompresses ZTE/Telecom b01odmv3 m01_sig.bin (magic 0x20221220, AES-128-ECB + zlib).
func DecryptM01Sig(raw []byte) ([]AppCatalogItem, string, error) {
	if len(raw) < 36 {
		return nil, "", errors.New("m01_sig.bin 长度不足")
	}
	if raw[0] != 0x20 || raw[1] != 0x22 || raw[2] != 0x12 || raw[3] != 0x20 {
		return nil, "", fmt.Errorf("m01_sig.bin 魔数不匹配: %x", raw[0:4])
	}
	ver := fmt.Sprintf("%d.%d.%d.%d", raw[16], raw[17], raw[18], raw[19])
	key := []byte{
		0x02, 0x00, 0x02, 0x01, 0x00, 0x06, 0x00, 0x06,
		0x00, 0x00, 0x00, 0x00, raw[12], raw[13], raw[14], raw[15],
	}
	cipherData := raw[20:]
	if rem := len(cipherData) % aes.BlockSize; rem != 0 {
		cipherData = cipherData[:len(cipherData)-rem]
	}
	if len(cipherData) == 0 {
		return nil, ver, errors.New("m01_sig.bin 密文为空")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ver, err
	}
	plain := make([]byte, len(cipherData))
	for off := 0; off < len(cipherData); off += aes.BlockSize {
		block.Decrypt(plain[off:off+aes.BlockSize], cipherData[off:off+aes.BlockSize])
	}
	zr, err := zlib.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, ver, fmt.Errorf("zlib 解压失败: %v", err)
	}
	defer zr.Close()
	jsonBytes, err := io.ReadAll(zr)
	if err != nil {
		return nil, ver, fmt.Errorf("zlib 读取失败: %v", err)
	}

	var parsed struct {
		AppDesc map[string]struct {
			AppID int    `json:"appid"`
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"appdesc"`
		Sigs map[string]interface{} `json:"sigs"`
	}
	if err := json.Unmarshal(jsonBytes, &parsed); err != nil {
		return nil, ver, fmt.Errorf("JSON 解析失败: %v", err)
	}

	apps := map[int]string{}
	domains := map[int][]string{}
	for _, info := range parsed.AppDesc {
		nm := strings.TrimSpace(info.Name)
		if info.AppID > 0 && nm != "" && apps[info.AppID] == "" {
			apps[info.AppID] = nm
		}
		v := strings.TrimSpace(info.Value)
		if info.AppID > 0 && v != "" && !strings.ContainsAny(v, " /:") && (v[0] < '0' || v[0] > '9') {
			lst := domains[info.AppID]
			dup := false
			for _, x := range lst {
				if x == v {
					dup = true
					break
				}
			}
			if !dup && len(lst) < 2 {
				domains[info.AppID] = append(lst, v)
			}
		}
	}

	var walkSigs func(node interface{})
	walkSigs = func(node interface{}) {
		switch t := node.(type) {
		case map[string]interface{}:
			if aidF, ok := t["appid"].(float64); ok {
				aid := int(aidF)
				if nm, ok2 := t["name"].(string); ok2 {
					nm = strings.TrimSpace(nm)
					if aid > 0 && nm != "" && apps[aid] == "" {
						apps[aid] = nm
					}
				}
			}
			for _, v := range t {
				walkSigs(v)
			}
		case []interface{}:
			for _, v := range t {
				walkSigs(v)
			}
		}
	}
	walkSigs(parsed.Sigs)

	if len(apps) == 0 {
		return nil, ver, errors.New("未解析到任何应用条目")
	}

	items := make([]AppCatalogItem, 0, len(apps))
	for aid, nm := range apps {
		items = append(items, AppCatalogItem{
			ID:       aid,
			Name:     nm,
			Category: classifyAppEntry(aid, nm),
			Domains:  domains[aid],
			Popular:  popularAppIDSet[aid],
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Popular != items[j].Popular {
			return items[i].Popular
		}
		return items[i].ID < items[j].ID
	})
	return items, ver, nil
}

// RefreshAppCatalogFromModem pulls the live m01_sig.bin from the connected modem and refreshes the in-memory catalog.
func RefreshAppCatalogFromModem(m *ModemClient) map[string]interface{} {
	cmd := "P=''; for f in /opt/upt/apps/apps/opt/preinstall/b01odmv3/files/m01_sig.bin /opt/preinstall/b01odmv3/files/m01_sig.bin /opt/upt/apps/apps/opt/apps/b01odmv3/files/m01_sig.bin; do [ -f \"$f\" ] && P=\"$f\" && break; done; " +
		"[ -z \"$P\" ] && P=$(find /opt/upt /opt/apps /usr/plugin -name m01_sig.bin 2>/dev/null | sed -n 1p); " +
		"echo '@@SIGPATH@@'; echo \"$P\"; echo '@@SIGHEX@@'; if [ -n \"$P\" ]; then hexdump -v -e '32/1 \"%02x\" \"\\n\"' \"$P\"; fi"
	out, err := m.execTelnet(cmd, 20*time.Second)
	if err != nil {
		res := GetFullAppCatalogMeta()
		res["refresh_ok"] = false
		res["refresh_msg"] = "读取光猫特征库失败（已回退内置全量库）: " + err.Error()
		return res
	}
	sec := splitSections(out)
	sigPath := strings.TrimSpace(sec["SIGPATH"])
	hexPart := strings.TrimSpace(sec["SIGHEX"])
	if sigPath == "" || hexPart == "" {
		res := GetFullAppCatalogMeta()
		res["refresh_ok"] = false
		res["refresh_msg"] = "当前光猫未发现 b01odmv3/m01_sig.bin，已使用内置 417 款参考库"
		return res
	}
	var hb strings.Builder
	hb.Grow(len(hexPart))
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			hb.WriteByte(c)
		}
	}
	raw, err := hex.DecodeString(hb.String())
	if err != nil {
		res := GetFullAppCatalogMeta()
		res["refresh_ok"] = false
		res["refresh_msg"] = "特征库十六进制解码失败（已回退内置库）: " + err.Error()
		return res
	}
	items, ver, err := DecryptM01Sig(raw)
	if err != nil {
		res := GetFullAppCatalogMeta()
		res["refresh_ok"] = false
		res["refresh_msg"] = "光猫特征库解密失败（已回退内置库）: " + err.Error()
		return res
	}
	setFullAppCatalog(items, "modem_live", ver)
	res := GetFullAppCatalogMeta()
	res["refresh_ok"] = true
	res["sig_path"] = sigPath
	res["refresh_msg"] = fmt.Sprintf("已从当前光猫实时解密同步 %d 款应用特征（版本 %s）", len(items), ver)
	return res
}
