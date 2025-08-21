# IR-scripts

## 주요 기능

- 현재 실행 중인 프로세스 목록 수집
- 네트워크 연결 현황 (TCP/UDP 세션) 저장
- 이벤트 로그 (시스템, 보안, 응용 프로그램) 덤프
- 서비스 및 드라이버 목록 추출
- 결과를 압축(zip)하여 보관 가능

## 실행 방법
- PowerShell을 관리자 권한으로 실행
- 스크립트 파일 실행
powershell -ExecutionPolicy Bypass -File .\KISA-IR-Collector.ps1
- 실행이 완료되면 IR_Results_<날짜시간> 폴더가 생성되며, 내부에 로그 및 덤프 파일이 저장된다.
