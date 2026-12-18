# Windows에서 Python용 임시 폴더 사용하기

Theora는 작업마다 호스트가 소유한 빈 로컬 폴더를 새로 만들고 세션 초기화 때 `filesystem.allowPrivateTemp`에 절대 경로를 배열로 전달한다. 이 경로의 **내용을 모두 삭제하고 루트의 기존 권한 목록을 교체**하므로 저장소, 공용 임시 폴더, 재사용할 폴더는 지정하지 않는다. 예측하기 어려운 이름을 쓰고 다른 샌드박스가 상위 폴더의 항목을 변경할 수 없는 위치를 선택한다.

```ts
import { mkdtemp, rmdir } from 'node:fs/promises'
import { join } from 'node:path'

const scratch = await mkdtemp(join(privateParent, 'task-'))
try {
  await SandboxManager.initialize({
    ...config,
    filesystem: {
      ...config.filesystem,
      allowPrivateTemp: [scratch],
    },
  })
  // 이 세션의 명령을 실행하고 자식 프로세스가 끝날 때까지 기다린다.
} finally {
  await SandboxManager.reset()
  await rmdir(scratch)
}
```

- 첫 경로가 자식의 `TEMP`와 `TMP`가 된다. Python은 `tempfile.TemporaryDirectory()`를 그대로 사용할 수 있다. 다른 경로를 쓰려면 `dir=`를 지정한다.
- 경로는 패턴 없이 지정한다. `allowWrite`, `allowCreate`, 다른 전용 루트와 동일하거나 상하위 관계인 경로는 사용할 수 없다. 정션, 공유 드라이브, 기존 파일이 있는 폴더, 차단 규칙과 겹치는 폴더도 피한다.
- Windows의 `srt-win`에서만 세션 단위로 지원한다. 명령별 설정, 파일 시스템 보호 비활성화, 다른 실행 방식은 거부한다. 실행 파일이 `allow-private-temp` 지원을 보고해야 한다. 기존 설치 버전이 호환되면 관리자 재등록 없이 실행 파일과 JavaScript를 함께 갱신한다.
- 직접 호출할 때는 `start`의 `grant.privateTemp` 또는 `acl grant --persistent` 입력의 `privateTemp`에 같은 배열을 넘긴다. 각 경로는 `exec --write-restricted-token --held-by <세션 PID> --write-root <경로>`로 전달한다. 환경 변수 지정은 JavaScript에서 수행한다.

## 권한의 범위

일반 쓰기 루트와 생성 전용 루트의 소유자 권한 상속은 그대로 유지한다. 전용 루트에는 샌드박스 그룹과 루트마다 새로 발급한 권한 식별자에 수정 권한을 부여하고, 호스트의 권한 목록 읽기·변경 권한을 하위에 상속한다. 소유자 권한 제한은 루트에만 둔다.

Windows의 [쓰기 제한 토큰](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken)은 세션별 쓰기를 구분한다. 읽기를 구분하기 위해 같은 식별자를 사용할 수 없으므로 샌드박스 그룹 전체에 루트 목록 조회, 권한 목록 읽기, 루트 삭제와 속성 변경을 거부한다. 생성 세션도 루트를 나열할 수 없다. 이름을 지정한 하위 항목 생성과 그 안에서의 작업은 가능하다.

**서로 신뢰하지 않는 세션 사이의 비밀 저장소로 사용할 수 없다.** 권한을 요청하지 않는 열기나 속성 확인은 가능할 수 있다. 같은 계정의 다른 세션은 상위 폴더 통과 검사를 생략하는 Windows 권한(`SeChangeNotifyPrivilege`)이 있다. Python이 상속을 끊고 공유 계정에 모든 권한을 준 하위 폴더의 정확한 경로를 알면 그 안을 읽고 쓸 수 있다. 실제 두 세션 시험에서 이를 확인했다.

## 종료와 재시도

마지막 세션이 권한을 반납하면 도우미가 장부의 폴더 식별자, 호스트 소유자, 전용 권한 항목을 확인한다. 남은 항목은 설치된 샌드박스 계정으로 연다. 열린 상위 폴더를 기준으로 이름 한 단계씩 처리하고 정션과 심볼릭 링크의 대상은 순회하지 않는다. 권한 목록을 복구해야 하면 샌드박스 계정이 소유하고 링크가 하나인 항목에만 적용한다. 성공하면 루트에는 호스트와 시스템, 관리자만 접근할 수 있다. 호스트는 빈 루트를 삭제한다.

호스트가 강제 종료되면 다음 복구 작업 또는 `srt-win acl forget "<전용 루트>"`에서 다시 처리한다. 파일 잠금, 바뀐 폴더 식별자, 소유자조차 권한 목록을 바꾸지 못하게 한 설정 등으로 실패하면 장부를 남긴다. `srt-win user status`의 `persistent_grants.create_pending`에서 경로와 사유를 확인한다. 잠금 해제 등 원인을 해결한 뒤 같은 경로를 다시 회수한다. 정리가 끝나기 전까지 해당 경로를 재사용하지 않는다.

## 실제 계정으로 검증하기

설치된 계정으로 읽고 실행할 수 있는 Python 3.12.16의 절대 경로를 `SRT_PRIVATE_TEMP_PYTHON`에 지정한다. 호스트의 임시 폴더는 일반 소유자 권한 정책을 사용하는 로컬 경로로 정한다. `cargo test --manifest-path vendor/srt-win-src/Cargo.toml --test private_temp -- --ignored`로 실제 계정 시험을 실행한다. 별도 시험용 도우미를 쓰려면 `SRT_PRIVATE_TEMP_EXE`를 지정한다.
