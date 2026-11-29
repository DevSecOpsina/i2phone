// Phone number parsing, formatting with country/city brackets and spaces,
// and geographic location resolution. English-only identifiers and labels.

// Comprehensive table of international country dial codes.
// Format: prefix -> { name: string, defaultAreaLen: number }
export const COUNTRY_CODES = {
  '1': { name: 'United States / Canada', defaultAreaLen: 3 },
  '7': { name: 'Russia', defaultAreaLen: 3 },
  '20': { name: 'Egypt', defaultAreaLen: 2 },
  '27': { name: 'South Africa', defaultAreaLen: 2 },
  '30': { name: 'Greece', defaultAreaLen: 2 },
  '31': { name: 'Netherlands', defaultAreaLen: 2 },
  '32': { name: 'Belgium', defaultAreaLen: 2 },
  '33': { name: 'France', defaultAreaLen: 1 },
  '34': { name: 'Spain', defaultAreaLen: 2 },
  '36': { name: 'Hungary', defaultAreaLen: 2 },
  '39': { name: 'Italy', defaultAreaLen: 2 },
  '40': { name: 'Romania', defaultAreaLen: 2 },
  '41': { name: 'Switzerland', defaultAreaLen: 2 },
  '43': { name: 'Austria', defaultAreaLen: 2 },
  '44': { name: 'United Kingdom', defaultAreaLen: 3 },
  '45': { name: 'Denmark', defaultAreaLen: 2 },
  '46': { name: 'Sweden', defaultAreaLen: 2 },
  '47': { name: 'Norway', defaultAreaLen: 2 },
  '48': { name: 'Poland', defaultAreaLen: 2 },
  '49': { name: 'Germany', defaultAreaLen: 2 },
  '51': { name: 'Peru', defaultAreaLen: 2 },
  '52': { name: 'Mexico', defaultAreaLen: 2 },
  '53': { name: 'Cuba', defaultAreaLen: 2 },
  '54': { name: 'Argentina', defaultAreaLen: 2 },
  '55': { name: 'Brazil', defaultAreaLen: 2 },
  '56': { name: 'Chile', defaultAreaLen: 2 },
  '57': { name: 'Colombia', defaultAreaLen: 2 },
  '58': { name: 'Venezuela', defaultAreaLen: 2 },
  '60': { name: 'Malaysia', defaultAreaLen: 2 },
  '61': { name: 'Australia', defaultAreaLen: 1 },
  '62': { name: 'Indonesia', defaultAreaLen: 2 },
  '63': { name: 'Philippines', defaultAreaLen: 2 },
  '64': { name: 'New Zealand', defaultAreaLen: 1 },
  '65': { name: 'Singapore', defaultAreaLen: 2 },
  '66': { name: 'Thailand', defaultAreaLen: 2 },
  '81': { name: 'Japan', defaultAreaLen: 2 },
  '82': { name: 'South Korea', defaultAreaLen: 2 },
  '84': { name: 'Vietnam', defaultAreaLen: 2 },
  '86': { name: 'China', defaultAreaLen: 2 },
  '90': { name: 'Turkey', defaultAreaLen: 3 },
  '91': { name: 'India', defaultAreaLen: 2 },
  '92': { name: 'Pakistan', defaultAreaLen: 2 },
  '93': { name: 'Afghanistan', defaultAreaLen: 2 },
  '94': { name: 'Sri Lanka', defaultAreaLen: 2 },
  '95': { name: 'Myanmar', defaultAreaLen: 2 },
  '98': { name: 'Iran', defaultAreaLen: 2 },
  '351': { name: 'Portugal', defaultAreaLen: 2 },
  '352': { name: 'Luxembourg', defaultAreaLen: 2 },
  '353': { name: 'Ireland', defaultAreaLen: 2 },
  '354': { name: 'Iceland', defaultAreaLen: 2 },
  '355': { name: 'Albania', defaultAreaLen: 2 },
  '356': { name: 'Malta', defaultAreaLen: 2 },
  '357': { name: 'Cyprus', defaultAreaLen: 2 },
  '358': { name: 'Finland', defaultAreaLen: 2 },
  '359': { name: 'Bulgaria', defaultAreaLen: 2 },
  '370': { name: 'Lithuania', defaultAreaLen: 2 },
  '371': { name: 'Latvia', defaultAreaLen: 2 },
  '372': { name: 'Estonia', defaultAreaLen: 2 },
  '373': { name: 'Moldova', defaultAreaLen: 2 },
  '374': { name: 'Armenia', defaultAreaLen: 2 },
  '375': { name: 'Belarus', defaultAreaLen: 2 },
  '376': { name: 'Andorra', defaultAreaLen: 2 },
  '377': { name: 'Monaco', defaultAreaLen: 2 },
  '378': { name: 'San Marino', defaultAreaLen: 2 },
  '380': { name: 'Ukraine', defaultAreaLen: 2 },
  '381': { name: 'Serbia', defaultAreaLen: 2 },
  '382': { name: 'Montenegro', defaultAreaLen: 2 },
  '385': { name: 'Croatia', defaultAreaLen: 2 },
  '386': { name: 'Slovenia', defaultAreaLen: 2 },
  '387': { name: 'Bosnia and Herzegovina', defaultAreaLen: 2 },
  '389': { name: 'North Macedonia', defaultAreaLen: 2 },
  '420': { name: 'Czech Republic', defaultAreaLen: 2 },
  '421': { name: 'Slovakia', defaultAreaLen: 2 },
  '852': { name: 'Hong Kong', defaultAreaLen: 2 },
  '853': { name: 'Macau', defaultAreaLen: 2 },
  '855': { name: 'Cambodia', defaultAreaLen: 2 },
  '856': { name: 'Laos', defaultAreaLen: 2 },
  '880': { name: 'Bangladesh', defaultAreaLen: 2 },
  '886': { name: 'Taiwan', defaultAreaLen: 2 },
  '960': { name: 'Maldives', defaultAreaLen: 2 },
  '961': { name: 'Lebanon', defaultAreaLen: 2 },
  '962': { name: 'Jordan', defaultAreaLen: 2 },
  '963': { name: 'Syria', defaultAreaLen: 2 },
  '964': { name: 'Iraq', defaultAreaLen: 2 },
  '965': { name: 'Kuwait', defaultAreaLen: 2 },
  '966': { name: 'Saudi Arabia', defaultAreaLen: 2 },
  '967': { name: 'Yemen', defaultAreaLen: 2 },
  '968': { name: 'Oman', defaultAreaLen: 2 },
  '970': { name: 'Palestine', defaultAreaLen: 2 },
  '971': { name: 'United Arab Emirates', defaultAreaLen: 1 },
  '972': { name: 'Israel', defaultAreaLen: 2 },
  '973': { name: 'Bahrain', defaultAreaLen: 2 },
  '974': { name: 'Qatar', defaultAreaLen: 2 },
  '975': { name: 'Bhutan', defaultAreaLen: 2 },
  '976': { name: 'Mongolia', defaultAreaLen: 2 },
  '977': { name: 'Nepal', defaultAreaLen: 2 },
  '992': { name: 'Tajikistan', defaultAreaLen: 2 },
  '993': { name: 'Turkmenistan', defaultAreaLen: 2 },
  '994': { name: 'Azerbaijan', defaultAreaLen: 2 },
  '995': { name: 'Georgia', defaultAreaLen: 2 },
  '996': { name: 'Kyrgyzstan', defaultAreaLen: 3 },
  '998': { name: 'Uzbekistan', defaultAreaLen: 2 },
};

// Sorted list of country dial codes by length descending for longest-prefix match.
const SORTED_COUNTRY_CODES = Object.keys(COUNTRY_CODES).sort((a, b) => b.length - a.length);

// Area code directory: key format `${countryCode}:${areaCode}` -> { city, country }
const AREA_DIRECTORY = {
  // --- Russia (+7) Area Codes ---
  '7:495': { city: 'Moscow', country: 'Russia' },
  '7:496': { city: 'Moscow Region', country: 'Russia' },
  '7:498': { city: 'Moscow Region', country: 'Russia' },
  '7:499': { city: 'Moscow', country: 'Russia' },
  '7:812': { city: 'Saint Petersburg', country: 'Russia' },
  '7:813': { city: 'Leningrad Region', country: 'Russia' },
  '7:383': { city: 'Novosibirsk', country: 'Russia' },
  '7:343': { city: 'Yekaterinburg', country: 'Russia' },
  '7:843': { city: 'Kazan', country: 'Russia' },
  '7:831': { city: 'Nizhny Novgorod', country: 'Russia' },
  '7:351': { city: 'Chelyabinsk', country: 'Russia' },
  '7:347': { city: 'Ufa', country: 'Russia' },
  '7:846': { city: 'Samara', country: 'Russia' },
  '7:863': { city: 'Rostov-on-Don', country: 'Russia' },
  '7:391': { city: 'Krasnoyarsk', country: 'Russia' },
  '7:381': { city: 'Omsk', country: 'Russia' },
  '7:473': { city: 'Voronezh', country: 'Russia' },
  '7:342': { city: 'Perm', country: 'Russia' },
  '7:844': { city: 'Volgograd', country: 'Russia' },
  '7:845': { city: 'Saratov', country: 'Russia' },
  '7:861': { city: 'Krasnodar', country: 'Russia' },
  '7:862': { city: 'Sochi', country: 'Russia' },
  '7:848': { city: 'Tolyatti', country: 'Russia' },
  '7:382': { city: 'Tomsk', country: 'Russia' },
  '7:385': { city: 'Barnaul', country: 'Russia' },
  '7:842': { city: 'Ulyanovsk', country: 'Russia' },
  '7:485': { city: 'Yaroslavl', country: 'Russia' },
  '7:401': { city: 'Kaliningrad', country: 'Russia' },
  '7:814': { city: 'Petrozavodsk', country: 'Russia' },
  '7:345': { city: 'Tyumen', country: 'Russia' },
  '7:341': { city: 'Izhevsk', country: 'Russia' },
  '7:395': { city: 'Irkutsk', country: 'Russia' },
  '7:482': { city: 'Tver', country: 'Russia' },
  '7:487': { city: 'Tula', country: 'Russia' },
  '7:471': { city: 'Kursk', country: 'Russia' },
  '7:472': { city: 'Belgorod', country: 'Russia' },
  '7:484': { city: 'Kaluga', country: 'Russia' },
  '7:486': { city: 'Oryol', country: 'Russia' },
  '7:474': { city: 'Lipetsk', country: 'Russia' },
  '7:475': { city: 'Tambov', country: 'Russia' },
  '7:491': { city: 'Ryazan', country: 'Russia' },
  '7:492': { city: 'Vladimir', country: 'Russia' },
  '7:493': { city: 'Ivanovo', country: 'Russia' },
  '7:494': { city: 'Kostroma', country: 'Russia' },
  '7:481': { city: 'Smolensk', country: 'Russia' },
  '7:483': { city: 'Bryansk', country: 'Russia' },
  '7:815': { city: 'Murmansk', country: 'Russia' },
  '7:816': { city: 'Veliky Novgorod', country: 'Russia' },
  '7:817': { city: 'Vologda', country: 'Russia' },
  '7:818': { city: 'Arkhangelsk', country: 'Russia' },
  '7:820': { city: 'Cherepovets', country: 'Russia' },
  '7:821': { city: 'Syktyvkar', country: 'Russia' },
  '7:833': { city: 'Kirov', country: 'Russia' },
  '7:834': { city: 'Saransk', country: 'Russia' },
  '7:835': { city: 'Cheboksary', country: 'Russia' },
  '7:836': { city: 'Yoshkar-Ola', country: 'Russia' },
  '7:841': { city: 'Penza', country: 'Russia' },
  '7:851': { city: 'Astrakhan', country: 'Russia' },
  '7:855': { city: 'Naberezhnye Chelny', country: 'Russia' },
  '7:865': { city: 'Stavropol', country: 'Russia' },
  '7:866': { city: 'Nalchik', country: 'Russia' },
  '7:867': { city: 'Vladikavkaz', country: 'Russia' },
  '7:871': { city: 'Grozny', country: 'Russia' },
  '7:872': { city: 'Makhachkala', country: 'Russia' },
  '7:873': { city: 'Magas / Nazran', country: 'Russia' },
  '7:877': { city: 'Maykop', country: 'Russia' },
  '7:878': { city: 'Cherkessk', country: 'Russia' },
  '7:879': { city: 'Pyatigorsk / Kislovodsk', country: 'Russia' },
  '7:869': { city: 'Sevastopol', country: 'Russia' },
  '7:352': { city: 'Kurgan', country: 'Russia' },
  '7:353': { city: 'Orenburg', country: 'Russia' },
  '7:384': { city: 'Kemerovo', country: 'Russia' },
  '7:390': { city: 'Abakan', country: 'Russia' },
  '7:394': { city: 'Kyzyl', country: 'Russia' },
  '7:301': { city: 'Ulan-Ude', country: 'Russia' },
  '7:302': { city: 'Chita', country: 'Russia' },
  '7:411': { city: 'Yakutsk', country: 'Russia' },
  '7:413': { city: 'Magadan', country: 'Russia' },
  '7:415': { city: 'Petropavlovsk-Kamchatsky', country: 'Russia' },
  '7:416': { city: 'Blagoveshchensk', country: 'Russia' },
  '7:421': { city: 'Khabarovsk', country: 'Russia' },
  '7:423': { city: 'Vladivostok', country: 'Russia' },
  '7:424': { city: 'Yuzhno-Sakhalinsk', country: 'Russia' },
  '7:426': { city: 'Birobidzhan', country: 'Russia' },
  '7:847': { city: 'Elista', country: 'Russia' },

  // --- Kazakhstan (+7) Area Codes ---
  '7:7172': { city: 'Astana', country: 'Kazakhstan' },
  '7:727': { city: 'Almaty', country: 'Kazakhstan' },
  '7:7252': { city: 'Shymkent', country: 'Kazakhstan' },
  '7:7212': { city: 'Karaganda', country: 'Kazakhstan' },
  '7:7142': { city: 'Kostanay', country: 'Kazakhstan' },
  '7:7182': { city: 'Pavlodar', country: 'Kazakhstan' },
  '7:7112': { city: 'Uralsk', country: 'Kazakhstan' },
  '7:7122': { city: 'Atyrau', country: 'Kazakhstan' },
  '7:7292': { city: 'Aktau', country: 'Kazakhstan' },
  '7:7132': { city: 'Aktobe', country: 'Kazakhstan' },
  '7:7152': { city: 'Petropavlovsk', country: 'Kazakhstan' },
  '7:7232': { city: 'Ust-Kamenogorsk', country: 'Kazakhstan' },
  '7:7222': { city: 'Semey', country: 'Kazakhstan' },
  '7:7262': { city: 'Taraz', country: 'Kazakhstan' },
  '7:7242': { city: 'Kyzylorda', country: 'Kazakhstan' },
  '7:7282': { city: 'Taldykorgan', country: 'Kazakhstan' },
  '7:7162': { city: 'Kokshetau', country: 'Kazakhstan' },

  // --- United States & Canada (+1) Area Codes ---
  '1:212': { city: 'New York', country: 'United States' },
  '1:332': { city: 'New York', country: 'United States' },
  '1:646': { city: 'New York', country: 'United States' },
  '1:718': { city: 'New York', country: 'United States' },
  '1:917': { city: 'New York', country: 'United States' },
  '1:929': { city: 'New York', country: 'United States' },
  '1:213': { city: 'Los Angeles', country: 'United States' },
  '1:310': { city: 'Los Angeles', country: 'United States' },
  '1:323': { city: 'Los Angeles', country: 'United States' },
  '1:424': { city: 'Los Angeles', country: 'United States' },
  '1:661': { city: 'Los Angeles', country: 'United States' },
  '1:818': { city: 'Los Angeles', country: 'United States' },
  '1:312': { city: 'Chicago', country: 'United States' },
  '1:773': { city: 'Chicago', country: 'United States' },
  '1:872': { city: 'Chicago', country: 'United States' },
  '1:713': { city: 'Houston', country: 'United States' },
  '1:281': { city: 'Houston', country: 'United States' },
  '1:832': { city: 'Houston', country: 'United States' },
  '1:415': { city: 'San Francisco', country: 'United States' },
  '1:628': { city: 'San Francisco', country: 'United States' },
  '1:206': { city: 'Seattle', country: 'United States' },
  '1:564': { city: 'Seattle', country: 'United States' },
  '1:202': { city: 'Washington D.C.', country: 'United States' },
  '1:617': { city: 'Boston', country: 'United States' },
  '1:857': { city: 'Boston', country: 'United States' },
  '1:305': { city: 'Miami', country: 'United States' },
  '1:786': { city: 'Miami', country: 'United States' },
  '1:404': { city: 'Atlanta', country: 'United States' },
  '1:678': { city: 'Atlanta', country: 'United States' },
  '1:470': { city: 'Atlanta', country: 'United States' },
  '1:214': { city: 'Dallas', country: 'United States' },
  '1:469': { city: 'Dallas', country: 'United States' },
  '1:972': { city: 'Dallas', country: 'United States' },
  '1:512': { city: 'Austin', country: 'United States' },
  '1:737': { city: 'Austin', country: 'United States' },
  '1:408': { city: 'San Jose', country: 'United States' },
  '1:669': { city: 'San Jose', country: 'United States' },
  '1:619': { city: 'San Diego', country: 'United States' },
  '1:858': { city: 'San Diego', country: 'United States' },
  '1:702': { city: 'Las Vegas', country: 'United States' },
  '1:725': { city: 'Las Vegas', country: 'United States' },
  '1:602': { city: 'Phoenix', country: 'United States' },
  '1:480': { city: 'Phoenix', country: 'United States' },
  '1:623': { city: 'Phoenix', country: 'United States' },
  '1:303': { city: 'Denver', country: 'United States' },
  '1:720': { city: 'Denver', country: 'United States' },
  '1:215': { city: 'Philadelphia', country: 'United States' },
  '1:267': { city: 'Philadelphia', country: 'United States' },
  '1:313': { city: 'Detroit', country: 'United States' },
  '1:612': { city: 'Minneapolis', country: 'United States' },
  '1:651': { city: 'Saint Paul', country: 'United States' },
  '1:503': { city: 'Portland', country: 'United States' },
  '1:971': { city: 'Portland', country: 'United States' },
  '1:808': { city: 'Honolulu', country: 'United States' },
  '1:416': { city: 'Toronto', country: 'Canada' },
  '1:647': { city: 'Toronto', country: 'Canada' },
  '1:437': { city: 'Toronto', country: 'Canada' },
  '1:514': { city: 'Montreal', country: 'Canada' },
  '1:438': { city: 'Montreal', country: 'Canada' },
  '1:604': { city: 'Vancouver', country: 'Canada' },
  '1:778': { city: 'Vancouver', country: 'Canada' },
  '1:236': { city: 'Vancouver', country: 'Canada' },
  '1:403': { city: 'Calgary', country: 'Canada' },
  '1:587': { city: 'Calgary', country: 'Canada' },
  '1:825': { city: 'Calgary', country: 'Canada' },
  '1:613': { city: 'Ottawa', country: 'Canada' },
  '1:343': { city: 'Ottawa', country: 'Canada' },
  '1:780': { city: 'Edmonton', country: 'Canada' },
  '1:204': { city: 'Winnipeg', country: 'Canada' },
  '1:431': { city: 'Winnipeg', country: 'Canada' },
  '1:902': { city: 'Halifax', country: 'Canada' },

  // --- United Kingdom (+44) Area Codes ---
  '44:20': { city: 'London', country: 'United Kingdom' },
  '44:121': { city: 'Birmingham', country: 'United Kingdom' },
  '44:161': { city: 'Manchester', country: 'United Kingdom' },
  '44:141': { city: 'Glasgow', country: 'United Kingdom' },
  '44:131': { city: 'Edinburgh', country: 'United Kingdom' },
  '44:151': { city: 'Liverpool', country: 'United Kingdom' },
  '44:113': { city: 'Leeds', country: 'United Kingdom' },
  '44:114': { city: 'Sheffield', country: 'United Kingdom' },
  '44:117': { city: 'Bristol', country: 'United Kingdom' },
  '44:191': { city: 'Newcastle', country: 'United Kingdom' },
  '44:28': { city: 'Belfast', country: 'United Kingdom' },

  // --- Germany (+49) Area Codes ---
  '49:30': { city: 'Berlin', country: 'Germany' },
  '49:89': { city: 'Munich', country: 'Germany' },
  '49:69': { city: 'Frankfurt', country: 'Germany' },
  '49:40': { city: 'Hamburg', country: 'Germany' },
  '49:221': { city: 'Cologne', country: 'Germany' },
  '49:711': { city: 'Stuttgart', country: 'Germany' },
  '49:211': { city: 'Dusseldorf', country: 'Germany' },
  '49:341': { city: 'Leipzig', country: 'Germany' },
  '49:351': { city: 'Dresden', country: 'Germany' },
  '49:911': { city: 'Nuremberg', country: 'Germany' },
  '49:511': { city: 'Hanover', country: 'Germany' },
  '49:201': { city: 'Essen', country: 'Germany' },
  '49:231': { city: 'Dortmund', country: 'Germany' },
  '49:421': { city: 'Bremen', country: 'Germany' },

  // --- France (+33) Area Codes ---
  '33:1': { city: 'Paris', country: 'France' },
  '33:2': { city: 'Northwest', country: 'France' },
  '33:3': { city: 'Northeast', country: 'France' },
  '33:4': { city: 'Southeast (Lyon / Marseille)', country: 'France' },
  '33:5': { city: 'Southwest (Bordeaux / Toulouse)', country: 'France' },

  // --- Italy (+39) Area Codes ---
  '39:06': { city: 'Rome', country: 'Italy' },
  '39:02': { city: 'Milan', country: 'Italy' },
  '39:081': { city: 'Naples', country: 'Italy' },
  '39:011': { city: 'Turin', country: 'Italy' },
  '39:055': { city: 'Florence', country: 'Italy' },
  '39:051': { city: 'Bologna', country: 'Italy' },
  '39:010': { city: 'Genoa', country: 'Italy' },
  '39:041': { city: 'Venice', country: 'Italy' },
  '39:091': { city: 'Palermo', country: 'Italy' },

  // --- Spain (+34) Area Codes ---
  '34:91': { city: 'Madrid', country: 'Spain' },
  '34:93': { city: 'Barcelona', country: 'Spain' },
  '34:96': { city: 'Valencia', country: 'Spain' },
  '34:95': { city: 'Seville / Malaga', country: 'Spain' },
  '34:94': { city: 'Bilbao', country: 'Spain' },

  // --- Ukraine (+380) Area Codes ---
  '380:44': { city: 'Kyiv', country: 'Ukraine' },
  '380:57': { city: 'Kharkiv', country: 'Ukraine' },
  '380:48': { city: 'Odesa', country: 'Ukraine' },
  '380:56': { city: 'Dnipro', country: 'Ukraine' },
  '380:32': { city: 'Lviv', country: 'Ukraine' },
  '380:61': { city: 'Zaporizhzhia', country: 'Ukraine' },

  // --- Belarus (+375) Area Codes ---
  '375:17': { city: 'Minsk', country: 'Belarus' },
  '375:162': { city: 'Brest', country: 'Belarus' },
  '375:212': { city: 'Vitebsk', country: 'Belarus' },
  '375:232': { city: 'Gomel', country: 'Belarus' },
  '375:152': { city: 'Grodno', country: 'Belarus' },
  '375:222': { city: 'Mogilev', country: 'Belarus' },

  // --- Japan (+81) Area Codes ---
  '81:3': { city: 'Tokyo', country: 'Japan' },
  '81:6': { city: 'Osaka', country: 'Japan' },
  '81:52': { city: 'Nagoya', country: 'Japan' },
  '81:11': { city: 'Sapporo', country: 'Japan' },
  '81:92': { city: 'Fukuoka', country: 'Japan' },
  '81:45': { city: 'Yokohama', country: 'Japan' },
  '81:75': { city: 'Kyoto', country: 'Japan' },
  '81:78': { city: 'Kobe', country: 'Japan' },

  // --- China (+86) Area Codes ---
  '86:10': { city: 'Beijing', country: 'China' },
  '86:21': { city: 'Shanghai', country: 'China' },
  '86:20': { city: 'Guangzhou', country: 'China' },
  '86:755': { city: 'Shenzhen', country: 'China' },
  '86:28': { city: 'Chengdu', country: 'China' },
  '86:27': { city: 'Wuhan', country: 'China' },
  '86:571': { city: 'Hangzhou', country: 'China' },
  '86:25': { city: 'Nanjing', country: 'China' },
  '86:23': { city: 'Chongqing', country: 'China' },
  '86:29': { city: "Xi'an", country: 'China' },

  // --- Turkey (+90) Area Codes ---
  '90:212': { city: 'Istanbul (Europe)', country: 'Turkey' },
  '90:216': { city: 'Istanbul (Asia)', country: 'Turkey' },
  '90:312': { city: 'Ankara', country: 'Turkey' },
  '90:232': { city: 'Izmir', country: 'Turkey' },
  '90:242': { city: 'Antalya', country: 'Turkey' },
  '90:224': { city: 'Bursa', country: 'Turkey' },

  // --- UAE (+971) Area Codes ---
  '971:2': { city: 'Abu Dhabi', country: 'United Arab Emirates' },
  '971:4': { city: 'Dubai', country: 'United Arab Emirates' },
  '971:6': { city: 'Sharjah / Ajman', country: 'United Arab Emirates' },

  // --- Israel (+972) Area Codes ---
  '972:3': { city: 'Tel Aviv', country: 'Israel' },
  '972:2': { city: 'Jerusalem', country: 'Israel' },
  '972:4': { city: 'Haifa', country: 'Israel' },

  // --- Poland (+48) Area Codes ---
  '48:22': { city: 'Warsaw', country: 'Poland' },
  '48:12': { city: 'Krakow', country: 'Poland' },
  '48:71': { city: 'Wroclaw', country: 'Poland' },
  '48:58': { city: 'Gdansk', country: 'Poland' },
  '48:61': { city: 'Poznan', country: 'Poland' },

  // --- Netherlands (+31) Area Codes ---
  '31:20': { city: 'Amsterdam', country: 'Netherlands' },
  '31:10': { city: 'Rotterdam', country: 'Netherlands' },
  '31:70': { city: 'The Hague', country: 'Netherlands' },
  '31:30': { city: 'Utrecht', country: 'Netherlands' },

  // --- Switzerland (+41) Area Codes ---
  '41:44': { city: 'Zurich', country: 'Switzerland' },
  '41:22': { city: 'Geneva', country: 'Switzerland' },
  '41:31': { city: 'Bern', country: 'Switzerland' },
  '41:61': { city: 'Basel', country: 'Switzerland' },

  // --- Austria (+43) Area Codes ---
  '43:1': { city: 'Vienna', country: 'Austria' },
  '43:316': { city: 'Graz', country: 'Austria' },
  '43:732': { city: 'Linz', country: 'Austria' },
  '43:662': { city: 'Salzburg', country: 'Austria' },
};

// Known 4-digit Kazakhstan landline area code prefixes.
const KZ_4DIGIT_AREAS = new Set(['7172', '7252', '7142', '7182', '7112', '7122', '7292', '7132', '7152', '7232', '7222', '7262', '7242', '7282', '7162', '7212']);

/**
 * Parses raw input into phone components: country code, area code, subscriber digits, and location.
 */
export function parsePhoneNumber(rawInput) {
  const clean = String(rawInput ?? '').trim();
  if (!clean) {
    return { isShort: false, countryCode: '', areaCode: '', subscriber: '', country: '', city: '', location: '', rawDigits: '' };
  }

  // Preserve DTMF / special dialpad strings like *100#, 9196, etc.
  if (clean.includes('*') || clean.includes('#')) {
    return { isShort: true, raw: clean, location: '', rawDigits: clean };
  }

  const hasPlus = clean.startsWith('+');
  const digits = clean.replace(/\D/g, '');

  if (!digits) {
    return { isShort: false, countryCode: '', areaCode: '', subscriber: '', country: '', city: '', location: '', rawDigits: hasPlus ? '+' : '' };
  }

  // Extensions and short numbers (<= 5 digits without leading + and not starting with national trunk 8/7)
  if (!hasPlus && digits.length <= 5 && !digits.startsWith('8') && !digits.startsWith('7') && !digits.startsWith('1')) {
    return { isShort: true, raw: digits, location: '', rawDigits: digits };
  }

  let countryCode = '';
  let nationalDigits = '';
  let isRussianTrunk8 = false;

  if (hasPlus) {
    for (const code of SORTED_COUNTRY_CODES) {
      if (digits.startsWith(code)) {
        countryCode = code;
        nationalDigits = digits.slice(code.length);
        break;
      }
    }
    if (!countryCode) {
      // Unknown country prefix, fallback to first 2-3 digits
      countryCode = digits.slice(0, Math.min(3, digits.length));
      nationalDigits = digits.slice(countryCode.length);
    }
  } else if (digits.startsWith('8') && digits.length >= 2) {
    // Russian national trunk dialing (e.g. 8495... or 8999...)
    countryCode = '8';
    nationalDigits = digits.slice(1);
    isRussianTrunk8 = true;
  } else if (digits.startsWith('7') && digits.length >= 2) {
    countryCode = '7';
    nationalDigits = digits.slice(1);
  } else if (digits.startsWith('1') && digits.length >= 10) {
    countryCode = '1';
    nationalDigits = digits.slice(1);
  } else {
    // Try matching international code without leading plus if long enough
    for (const code of SORTED_COUNTRY_CODES) {
      if (digits.startsWith(code) && digits.length > code.length + 3) {
        countryCode = code;
        nationalDigits = digits.slice(code.length);
        break;
      }
    }
    if (!countryCode) {
      countryCode = digits.slice(0, 1);
      nationalDigits = digits.slice(1);
    }
  }

  const effectiveCountryCode = isRussianTrunk8 ? '7' : countryCode;
  const countryEntry = COUNTRY_CODES[effectiveCountryCode] ?? { name: '', defaultAreaLen: 3 };
  let countryName = countryEntry.name;

  // Determine area code length and location
  let areaLen = countryEntry.defaultAreaLen;
  let cityName = '';

  if (effectiveCountryCode === '7') {
    // Check if Kazakhstan (area codes starting with 7)
    if (nationalDigits.startsWith('7')) {
      countryName = 'Kazakhstan';
      const four = nationalDigits.slice(0, 4);
      if (KZ_4DIGIT_AREAS.has(four)) {
        areaLen = 4;
      } else {
        areaLen = 3;
      }
      const dirEntry = AREA_DIRECTORY[`7:${nationalDigits.slice(0, areaLen)}`];
      if (dirEntry) {
        cityName = dirEntry.city;
        countryName = dirEntry.country;
      } else if (['700', '701', '702', '705', '707', '708', '771', '775', '776', '777', '778'].includes(nationalDigits.slice(0, 3))) {
        cityName = 'Mobile';
        countryName = 'Kazakhstan';
      }
    } else {
      countryName = 'Russia';
      areaLen = 3;
      const three = nationalDigits.slice(0, 3);
      const dirEntry = AREA_DIRECTORY[`7:${three}`];
      if (dirEntry) {
        cityName = dirEntry.city;
        countryName = dirEntry.country;
      } else if (three >= '900' && three <= '999') {
        cityName = 'Mobile';
        countryName = 'Russia';
      }
    }
  } else if (effectiveCountryCode === '1') {
    areaLen = 3;
    const three = nationalDigits.slice(0, 3);
    const dirEntry = AREA_DIRECTORY[`1:${three}`];
    if (dirEntry) {
      cityName = dirEntry.city;
      countryName = dirEntry.country;
    }
  } else if (effectiveCountryCode === '44') {
    if (nationalDigits.startsWith('20')) {
      areaLen = 2;
    } else if (nationalDigits.startsWith('1')) {
      areaLen = 3;
    } else if (nationalDigits.startsWith('7')) {
      areaLen = 2;
      cityName = 'Mobile';
    } else {
      areaLen = 3;
    }
    const dirEntry = AREA_DIRECTORY[`44:${nationalDigits.slice(0, areaLen)}`];
    if (dirEntry) {
      cityName = dirEntry.city;
      countryName = dirEntry.country;
    }
  } else if (effectiveCountryCode === '49') {
    // 2-digit major cities vs 3-digit
    const two = nationalDigits.slice(0, 2);
    if (['30', '40', '69', '89'].includes(two)) {
      areaLen = 2;
    } else if (['15', '16', '17'].includes(two)) {
      areaLen = 2;
      cityName = 'Mobile';
    } else {
      areaLen = 3;
    }
    const dirEntry = AREA_DIRECTORY[`49:${nationalDigits.slice(0, areaLen)}`];
    if (dirEntry) {
      cityName = dirEntry.city;
      countryName = dirEntry.country;
    }
  } else if (effectiveCountryCode === '33') {
    areaLen = 1;
    const one = nationalDigits.slice(0, 1);
    if (['6', '7'].includes(one)) {
      cityName = 'Mobile';
    }
    const dirEntry = AREA_DIRECTORY[`33:${one}`];
    if (dirEntry) {
      cityName = dirEntry.city;
      countryName = dirEntry.country;
    }
  } else if (effectiveCountryCode === '39') {
    const two = nationalDigits.slice(0, 2);
    if (two === '06' || two === '02') {
      areaLen = 2;
    } else if (two.startsWith('3')) {
      areaLen = 2;
      cityName = 'Mobile';
    } else {
      areaLen = 3;
    }
    const dirEntry = AREA_DIRECTORY[`39:${nationalDigits.slice(0, areaLen)}`];
    if (dirEntry) {
      cityName = dirEntry.city;
      countryName = dirEntry.country;
    }
  } else if (effectiveCountryCode === '34') {
    areaLen = 2;
    const two = nationalDigits.slice(0, 2);
    if (two.startsWith('6') || two.startsWith('7')) {
      cityName = 'Mobile';
    }
    const dirEntry = AREA_DIRECTORY[`34:${two}`];
    if (dirEntry) {
      cityName = dirEntry.city;
      countryName = dirEntry.country;
    }
  } else {
    // Check general area directory for this country
    for (const len of [4, 3, 2, 1]) {
      const candidate = nationalDigits.slice(0, len);
      const dirEntry = AREA_DIRECTORY[`${effectiveCountryCode}:${candidate}`];
      if (dirEntry) {
        areaLen = len;
        cityName = dirEntry.city;
        countryName = dirEntry.country;
        break;
      }
    }
  }

  const areaCode = nationalDigits.slice(0, areaLen);
  const subscriber = nationalDigits.slice(areaLen);

  let location = '';
  if (cityName && countryName) {
    location = `${cityName}, ${countryName}`;
  } else if (countryName) {
    location = countryName;
  }

  return {
    isShort: false,
    hasPlus,
    isRussianTrunk8,
    countryCode,
    effectiveCountryCode,
    areaCode,
    areaLen,
    subscriber,
    country: countryName,
    city: cityName,
    location,
    rawDigits: (hasPlus ? '+' : '') + digits,
  };
}

/**
 * Formats a phone number string:
 * Country code, city/area code in parentheses, and subscriber number grouped with spaces.
 * Example: +7 (495) 123 45 67
 */
export function formatPhoneNumber(rawInput) {
  const parsed = parsePhoneNumber(rawInput);
  if (parsed.isShort) return parsed.raw ?? '';
  if (!parsed.countryCode) return parsed.rawDigits ?? '';

  const prefix = parsed.isRussianTrunk8 ? '8' : `+${parsed.countryCode}`;

  if (!parsed.areaCode) {
    return prefix;
  }

  // While typing area code (less than required length and no subscriber digits)
  if (parsed.areaCode.length < parsed.areaLen && !parsed.subscriber) {
    return `${prefix} (${parsed.areaCode}`;
  }

  const areaPart = `(${parsed.areaCode})`;
  if (!parsed.subscriber) {
    return `${prefix} ${areaPart} `;
  }

  // Format subscriber number grouped with spaces
  let formattedSub = '';
  const sub = parsed.subscriber;

  if (['7', '380', '375'].includes(parsed.effectiveCountryCode)) {
    if (sub.length === 6) {
      // 2 - 2 - 2 grouping for 6-digit local numbers: 12 34 56
      const p1 = sub.slice(0, 2);
      const p2 = sub.slice(2, 4);
      const p3 = sub.slice(4, 6);
      formattedSub = [p1, p2, p3].filter(Boolean).join(' ');
    } else {
      // 3 - 2 - 2 grouping: 123 45 67
      const p1 = sub.slice(0, 3);
      const p2 = sub.slice(3, 5);
      const p3 = sub.slice(5, 7);
      const p4 = sub.slice(7);
      formattedSub = [p1, p2, p3, p4].filter(Boolean).join(' ');
    }
  } else if (parsed.effectiveCountryCode === '1') {
    // 3 - 4 grouping: 555 0123
    const p1 = sub.slice(0, 3);
    const p2 = sub.slice(3, 7);
    const p3 = sub.slice(7);
    formattedSub = [p1, p2, p3].filter(Boolean).join(' ');
  } else if (parsed.effectiveCountryCode === '49') {
    // 4 - 4 grouping: 1234 5678
    if (sub.length <= 4) {
      formattedSub = sub;
    } else {
      const p1 = sub.slice(0, 4);
      const p2 = sub.slice(4, 8);
      const p3 = sub.slice(8);
      formattedSub = [p1, p2, p3].filter(Boolean).join(' ');
    }
  } else if (parsed.effectiveCountryCode === '44') {
    // 4 - 4 or 3 - 4
    if (parsed.areaCode.length === 2) {
      const p1 = sub.slice(0, 4);
      const p2 = sub.slice(4, 8);
      const p3 = sub.slice(8);
      formattedSub = [p1, p2, p3].filter(Boolean).join(' ');
    } else {
      const p1 = sub.slice(0, 3);
      const p2 = sub.slice(3, 7);
      const p3 = sub.slice(7);
      formattedSub = [p1, p2, p3].filter(Boolean).join(' ');
    }
  } else if (parsed.effectiveCountryCode === '33') {
    // 2 - 2 - 2 - 2 grouping: 42 68 55 00
    const chunks = [];
    for (let i = 0; i < sub.length; i += 2) {
      chunks.push(sub.slice(i, i + 2));
    }
    formattedSub = chunks.join(' ');
  } else {
    // Generic grouping: 3 - 2 - 2 or chunks of 2 to 3
    if (sub.length <= 4) {
      formattedSub = sub;
    } else if (sub.length <= 7) {
      const p1 = sub.slice(0, 3);
      const p2 = sub.slice(3, 5);
      const p3 = sub.slice(5);
      formattedSub = [p1, p2, p3].filter(Boolean).join(' ');
    } else {
      const chunks = [];
      let rem = sub;
      while (rem.length > 0) {
        const take = rem.length > 4 ? 3 : rem.length;
        chunks.push(rem.slice(0, take));
        rem = rem.slice(take);
      }
      formattedSub = chunks.join(' ');
    }
  }

  return `${prefix} ${areaPart} ${formattedSub}`.trimEnd();
}

/**
 * Returns the geographic location (City, Country or Country) for a phone number.
 */
export function getPhoneLocation(rawInput) {
  const parsed = parsePhoneNumber(rawInput);
  return parsed.location || '';
}

/**
 * Convenience function returning both formatted representation and location string.
 */
export function formatAndLocate(rawInput) {
  const parsed = parsePhoneNumber(rawInput);
  const formatted = formatPhoneNumber(rawInput);
  return {
    formatted,
    location: parsed.location || '',
    city: parsed.city || '',
    country: parsed.country || '',
    isShort: parsed.isShort,
  };
}

/**
 * Formats an HTMLInputElement while typing and keeps the cursor position aligned.
 */
export function formatTargetNumberInput(input, locationElement) {
  if (!input) return;
  const oldValue = input.value;
  const oldSelectionStart = input.selectionStart ?? oldValue.length;

  // Count raw non-formatting characters before cursor
  const rawBeforeCursor = oldValue.slice(0, oldSelectionStart).replace(/[^\d+*#]/g, '').length;

  const { formatted, location } = formatAndLocate(oldValue);
  input.value = formatted;

  // Align cursor after that many raw characters in formatted text
  let newCursor = 0;
  let rawCount = 0;
  for (let i = 0; i < formatted.length; i++) {
    if (/[\d+*#]/.test(formatted[i])) {
      rawCount += 1;
    }
    if (rawCount === rawBeforeCursor) {
      newCursor = i + 1;
      break;
    }
  }
  if (rawBeforeCursor === 0) newCursor = 0;
  if (newCursor === 0 && formatted.length > 0 && rawBeforeCursor > 0) newCursor = formatted.length;

  try {
    input.setSelectionRange(newCursor, newCursor);
  } catch {
    // Ignore environments where selection is not supported
  }

  if (locationElement) {
    locationElement.textContent = location;
  }
}
